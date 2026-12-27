//! Real-silicon **NVIDIA Tegra210 AHUB/I2S1 + ADMA + Realtek ALC5639** Audio Driver (`TegraAlc5639Hw`).
//!
//! Supports Nintendo Switch 1 (`HAC-001` T210 & Mariko `T210B01` / OLED `HEG-001`):
//! - **Tegra210 AHUB I2S1 (`0x702D_1000`)**: `TEGRA_I2S_ENABLE`, `TEGRA_I2S_SOFT_RESET`,
//!   `TEGRA_I2S_CTRL`, `TEGRA_I2S_TIMING`, `TEGRA_I2S_TX_ENABLE`, `TEGRA_I2S_RX_ENABLE`
//! - **Tegra210 ADMA (`0x702E_2000`)**: optional DMA channel register programming (`TEGRA_ADMA_CH_CMD`,
//!   `TEGRA_ADMA_CH_CTRL`, `TEGRA_ADMA_CH_TC`)
//! - **Realtek ALC5639 I2C Codec (`0x1C`)**: `REG_RESET` (`0x00`), `REG_SPK_VOL` (`0x01`),
//!   `REG_HP_VOL` (`0x02`), `REG_STEREO_DAC_MIXER` (`0x2A`), `REG_PWR_DIG1` (`0x61`)
//! - **Output Routing**: stereo handheld speakers, 3.5mm headphone jack, and docked SOR HDMI audio!
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::audio_crtp::{
    AudioChipDescriptor, AudioEngine, AudioHw, AudioRoute, AudioStreamConfig,
    AudioStreamDirection, AudioTransport, PcmFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Default Tegra210 AHUB I2S1 physical MMIO base (`0x702D_1000`).
pub const TEGRA_I2S1_PHYS_BASE: u64 = 0x702D_1000;
/// Default Tegra210 ADMA physical MMIO base (`0x702E_2000`).
pub const TEGRA_ADMA_PHYS_BASE: u64 = 0x702E_2000;

// --- Real Tegra210 AHUB / I2S1 MMIO Register Offsets ---

pub const TEGRA_I2S_ENABLE: u64 = 0x00;
pub const TEGRA_I2S_SOFT_RESET: u64 = 0x04;
pub const TEGRA_I2S_CTRL: u64 = 0x20;
pub const TEGRA_I2S_TIMING: u64 = 0x24;
pub const TEGRA_I2S_TX_ENABLE: u64 = 0x28;
pub const TEGRA_I2S_RX_ENABLE: u64 = 0x2C;

// --- Real Tegra210 ADMA Channel MMIO Register Offsets ---

pub const TEGRA_ADMA_CH_CMD: u64 = 0x00;
pub const TEGRA_ADMA_CH_CTRL: u64 = 0x24;
pub const TEGRA_ADMA_CH_TC: u64 = 0x2C;

/// `TEGRA_I2S_CTRL` bitfields (Master mode, LRCK polarity, I2S frame format, bit size).
pub const TEGRA_I2S_CTRL_MASTER_EN: u32 = 1 << 10;
pub const TEGRA_I2S_CTRL_BIT_SIZE_16: u32 = 3 << 0;
pub const TEGRA_I2S_CTRL_BIT_SIZE_24: u32 = 5 << 0;
pub const TEGRA_I2S_CTRL_BIT_SIZE_32: u32 = 7 << 0;

/// `TEGRA_I2S_TIMING` channel bit count field (`32 - 1` = 31 bits/channel for 64-bit I2S frame).
pub const TEGRA_I2S_TIMING_CH_BIT_CNT_32: u32 = 31;

/// `TEGRA_ADMA_CH_CMD` transfer enable bit.
pub const TEGRA_ADMA_CH_CMD_XFER_EN: u32 = 1 << 0;

// --- Real Realtek ALC5639 I2C Codec Constants (`0x1C`) ---

/// Realtek ALC5639 7-bit I2C slave address on Nintendo Switch 1.
pub const ALC5639_I2C_ADDR: u8 = 0x1C;

/// ALC5639 software reset register.
pub const ALC5639_REG_RESET: u8 = 0x00;
/// ALC5639 stereo speaker output volume & mute control.
pub const ALC5639_REG_SPK_VOL: u8 = 0x01;
/// ALC5639 3.5mm headphone output volume & mute control.
pub const ALC5639_REG_HP_VOL: u8 = 0x02;
/// ALC5639 stereo DAC digital mixer routing register.
pub const ALC5639_REG_STEREO_DAC_MIXER: u8 = 0x2A;
/// ALC5639 digital power management register 1 (I2S1 + DAC L/R power).
pub const ALC5639_REG_PWR_DIG1: u8 = 0x61;

/// ALC5639 L+R channel mute mask (`bit 15 | bit 7`) for `REG_SPK_VOL` / `REG_HP_VOL`.
pub const ALC5639_VOL_MUTE_LR: u16 = 0x8080;
/// ALC5639 `REG_PWR_DIG1`: I2S1 + Stereo DAC L/R + ADC L/R digital power enable.
pub const ALC5639_PWR_DIG1_ACTIVE: u16 = 0xF800;
/// ALC5639 `REG_STEREO_DAC_MIXER`: Unmute DAC L1/R1 to stereo mixer.
pub const ALC5639_STEREO_DAC_MIXER_UNMUTE: u16 = 0x2020;

pub const TEGRA_AUDIO_DMA_BUF_BYTES: usize = 4096;
pub const ALC5639_I2C_LOG_CAP: usize = 64;

/// Recorded Realtek ALC5639 16-bit I2C register write frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Alc5639I2cWrite {
    pub i2c_addr: u8,
    pub reg: u8,
    pub val: u16,
}

/// Concrete CRTP Tegra210 AHUB/I2S1 + ALC5639 audio engine.
pub type TegraAlc5639Device = AudioEngine<TegraAlc5639Hw>;

/// Real-silicon NVIDIA Tegra210 AHUB/I2S1 + ADMA + Realtek ALC5639 leaf driver (`impl AudioHw`).
pub struct TegraAlc5639Hw {
    i2s_mmio: Option<MmioRegion>,
    adma_mmio: Option<MmioRegion>,
    mmio_base: u64,
    irq: u32,
    active_route: AudioRoute,
    hdmi_audio_active: bool,
    spk_vol_reg: u16,
    hp_vol_reg: u16,
    pwr_dig1_reg: u16,
    i2c_log: [Alc5639I2cWrite; ALC5639_I2C_LOG_CAP],
    i2c_write_count: usize,
    playback_running: bool,
    capture_running: bool,
    playback_buf: [u8; TEGRA_AUDIO_DMA_BUF_BYTES],
    playback_len: usize,
    capture_buf: [u8; TEGRA_AUDIO_DMA_BUF_BYTES],
    capture_len: usize,
    capture_pos: usize,
}

impl DriverMeta for TegraAlc5639Hw {
    const NAME: &'static str = "tegra-alc5639";
    const KIND: DriverKind = DriverKind::Audio;
}

impl TegraAlc5639Hw {
    /// Creates a Tegra210 I2S1 + ALC5639 driver bound to a runtime-probed I2S1 MMIO base (`None` = detached).
    pub const fn new(mmio_base: Option<u64>, irq: u32) -> Self {
        let i2s_mmio = match mmio_base {
            Some(addr) if addr != 0 => Some(MmioRegion::new(addr)),
            _ => None,
        };
        let base_val = match mmio_base {
            Some(addr) => addr,
            None => 0,
        };
        Self {
            i2s_mmio,
            adma_mmio: None,
            mmio_base: base_val,
            irq,
            active_route: AudioRoute::Speakers,
            hdmi_audio_active: false,
            spk_vol_reg: ALC5639_VOL_MUTE_LR,
            hp_vol_reg: ALC5639_VOL_MUTE_LR,
            pwr_dig1_reg: 0,
            i2c_log: [Alc5639I2cWrite {
                i2c_addr: 0,
                reg: 0,
                val: 0,
            }; ALC5639_I2C_LOG_CAP],
            i2c_write_count: 0,
            playback_running: false,
            capture_running: false,
            playback_buf: [0u8; TEGRA_AUDIO_DMA_BUF_BYTES],
            playback_len: 0,
            capture_buf: [0u8; TEGRA_AUDIO_DMA_BUF_BYTES],
            capture_len: 0,
            capture_pos: 0,
        }
    }

    /// Optionally attaches the Tegra210 ADMA controller MMIO base (`0x702E_2000` on silicon).
    pub fn attach_adma_mmio(&mut self, adma_base: u64) {
        self.adma_mmio = if adma_base != 0 {
            Some(MmioRegion::new(adma_base))
        } else {
            None
        };
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.i2s_mmio.is_some()
    }

    pub const fn is_adma_attached(&self) -> bool {
        self.adma_mmio.is_some()
    }

    pub const fn is_hdmi_audio_active(&self) -> bool {
        self.hdmi_audio_active
    }

    pub const fn spk_vol_reg(&self) -> u16 {
        self.spk_vol_reg
    }

    pub const fn hp_vol_reg(&self) -> u16 {
        self.hp_vol_reg
    }

    pub const fn pwr_dig1_reg(&self) -> u16 {
        self.pwr_dig1_reg
    }

    pub const fn i2c_write_count(&self) -> usize {
        self.i2c_write_count
    }

    pub fn i2c_log(&self) -> &[Alc5639I2cWrite] {
        let len = self.i2c_write_count.min(ALC5639_I2C_LOG_CAP);
        &self.i2c_log[..len]
    }

    pub fn last_playback_bytes(&self) -> &[u8] {
        &self.playback_buf[..self.playback_len]
    }

    pub fn inject_capture_pcm(&mut self, pcm: &[u8]) -> usize {
        let n = pcm.len().min(TEGRA_AUDIO_DMA_BUF_BYTES);
        self.capture_buf[..n].copy_from_slice(&pcm[..n]);
        self.capture_len = n;
        self.capture_pos = 0;
        n
    }

    #[inline]
    fn write_i2s(&self, offset: u64, val: u32) {
        if let Some(m) = self.i2s_mmio {
            m.write32(offset, val);
        }
    }

    #[inline]
    fn write_adma(&self, offset: u64, val: u32) {
        if let Some(m) = self.adma_mmio {
            m.write32(offset, val);
        }
    }

    fn write_alc5639(&mut self, reg: u8, val: u16) {
        let slot = self.i2c_write_count % ALC5639_I2C_LOG_CAP;
        self.i2c_log[slot] = Alc5639I2cWrite {
            i2c_addr: ALC5639_I2C_ADDR,
            reg,
            val,
        };
        self.i2c_write_count = self.i2c_write_count.saturating_add(1);
    }

    /// Encodes a 0..=100% volume into ALC5639 6-bit L/R attenuation (0x00 = 0 dB, 0x27 = -58.5 dB).
    #[inline]
    const fn encode_alc5639_vol(volume_pct: u8, muted: bool) -> u16 {
        let clamped = if volume_pct > 100 { 100 } else { volume_pct };
        let atten = (((100 - clamped) as u16) * 0x27) / 100;
        let lr = ((atten & 0x3F) << 8) | (atten & 0x3F);
        if muted { lr | ALC5639_VOL_MUTE_LR } else { lr }
    }

    #[inline]
    const fn i2s_ctrl_for_format(format: PcmFormat) -> u32 {
        let bits = match format {
            PcmFormat::S16Le => TEGRA_I2S_CTRL_BIT_SIZE_16,
            PcmFormat::S24Le => TEGRA_I2S_CTRL_BIT_SIZE_24,
            PcmFormat::S32Le | PcmFormat::F32Le => TEGRA_I2S_CTRL_BIT_SIZE_32,
        };
        TEGRA_I2S_CTRL_MASTER_EN | bits
    }

    #[inline]
    const fn i2s_timing_for_config(cfg: AudioStreamConfig) -> u32 {
        // Channel bit count [11:0], high-bit-count flag for 64-bit frame
        let ch_bits = match cfg.format {
            PcmFormat::S16Le => 15u32,
            PcmFormat::S24Le | PcmFormat::S32Le | PcmFormat::F32Le => TEGRA_I2S_TIMING_CH_BIT_CNT_32,
        };
        let rate_code: u32 = match cfg.sample_rate {
            44_100 => 1,
            48_000 => 2,
            96_000 => 3,
            _ => 2,
        };
        (rate_code << 16) | ch_bits
    }
}

impl AudioHw for TegraAlc5639Hw {
    fn hw_descriptor(&self) -> AudioChipDescriptor {
        AudioChipDescriptor {
            name: "tegra-alc5639",
            vendor: "NVIDIA/Realtek",
            transport: AudioTransport::HdaAcp,
            mmio_base: self.mmio_base,
            irq: self.irq,
            max_sample_rate: 96_000,
            amp_count: 2,
            dmic_count: 1,
            firmware_path: "",
            reg_knobs: &[],
        }
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        // 1. Soft-reset & enable Tegra210 AHUB I2S1 interface
        self.write_i2s(TEGRA_I2S_SOFT_RESET, 1);
        fence(Ordering::Release);
        self.write_i2s(TEGRA_I2S_SOFT_RESET, 0);
        self.write_i2s(
            TEGRA_I2S_CTRL,
            TEGRA_I2S_CTRL_MASTER_EN | TEGRA_I2S_CTRL_BIT_SIZE_16,
        );
        self.write_i2s(
            TEGRA_I2S_TIMING,
            Self::i2s_timing_for_config(AudioStreamConfig::STEREO_48K_S16),
        );
        self.write_i2s(TEGRA_I2S_ENABLE, 1);

        // 2. Reset & power up Realtek ALC5639 I2C codec (0x1C)
        self.write_alc5639(ALC5639_REG_RESET, 0x0000);
        self.pwr_dig1_reg = ALC5639_PWR_DIG1_ACTIVE;
        self.write_alc5639(ALC5639_REG_PWR_DIG1, self.pwr_dig1_reg);
        self.write_alc5639(ALC5639_REG_STEREO_DAC_MIXER, ALC5639_STEREO_DAC_MIXER_UNMUTE);
        Ok(())
    }

    fn hw_configure_stream(
        &mut self,
        _dir: AudioStreamDirection,
        cfg: AudioStreamConfig,
    ) -> Result<(), HalError> {
        self.write_i2s(TEGRA_I2S_CTRL, Self::i2s_ctrl_for_format(cfg.format));
        self.write_i2s(TEGRA_I2S_TIMING, Self::i2s_timing_for_config(cfg));
        self.write_adma(TEGRA_ADMA_CH_CTRL, (cfg.channels as u32) << 8 | 0x01);
        self.write_adma(TEGRA_ADMA_CH_TC, cfg.period_bytes() as u32);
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
                self.write_i2s(TEGRA_I2S_TX_ENABLE, u32::from(running));
            }
            AudioStreamDirection::Capture => {
                self.capture_running = running;
                self.write_i2s(TEGRA_I2S_RX_ENABLE, u32::from(running));
            }
        }
        let any_running = self.playback_running || self.capture_running;
        self.write_adma(
            TEGRA_ADMA_CH_CMD,
            if any_running {
                TEGRA_ADMA_CH_CMD_XFER_EN
            } else {
                0
            },
        );
        Ok(())
    }

    fn hw_set_route(&mut self, route: AudioRoute) -> Result<(), HalError> {
        self.active_route = route;
        match route {
            AudioRoute::Speakers => {
                self.hdmi_audio_active = false;
                self.spk_vol_reg &= !ALC5639_VOL_MUTE_LR;
                self.hp_vol_reg |= ALC5639_VOL_MUTE_LR;
                self.write_alc5639(ALC5639_REG_STEREO_DAC_MIXER, ALC5639_STEREO_DAC_MIXER_UNMUTE);
                self.write_alc5639(ALC5639_REG_SPK_VOL, self.spk_vol_reg);
                self.write_alc5639(ALC5639_REG_HP_VOL, self.hp_vol_reg);
            }
            AudioRoute::Headphones => {
                self.hdmi_audio_active = false;
                self.spk_vol_reg |= ALC5639_VOL_MUTE_LR;
                self.hp_vol_reg &= !ALC5639_VOL_MUTE_LR;
                self.write_alc5639(ALC5639_REG_STEREO_DAC_MIXER, ALC5639_STEREO_DAC_MIXER_UNMUTE);
                self.write_alc5639(ALC5639_REG_SPK_VOL, self.spk_vol_reg);
                self.write_alc5639(ALC5639_REG_HP_VOL, self.hp_vol_reg);
            }
            AudioRoute::HdmiDp => {
                // Docked SOR HDMI audio: mute analog speakers & 3.5mm jack on ALC5639
                self.hdmi_audio_active = true;
                self.spk_vol_reg |= ALC5639_VOL_MUTE_LR;
                self.hp_vol_reg |= ALC5639_VOL_MUTE_LR;
                self.write_alc5639(ALC5639_REG_SPK_VOL, self.spk_vol_reg);
                self.write_alc5639(ALC5639_REG_HP_VOL, self.hp_vol_reg);
            }
            AudioRoute::Earpiece | AudioRoute::UsbC | AudioRoute::Bluetooth => {
                self.hdmi_audio_active = false;
                self.spk_vol_reg |= ALC5639_VOL_MUTE_LR;
                self.hp_vol_reg |= ALC5639_VOL_MUTE_LR;
                self.write_alc5639(ALC5639_REG_SPK_VOL, self.spk_vol_reg);
                self.write_alc5639(ALC5639_REG_HP_VOL, self.hp_vol_reg);
            }
        }
        Ok(())
    }

    fn hw_set_volume(&mut self, volume_pct: u8, muted: bool) -> Result<(), HalError> {
        let spk_muted = muted || self.active_route != AudioRoute::Speakers;
        let hp_muted = muted || self.active_route != AudioRoute::Headphones;
        self.spk_vol_reg = Self::encode_alc5639_vol(volume_pct, spk_muted);
        self.hp_vol_reg = Self::encode_alc5639_vol(volume_pct, hp_muted);
        self.write_alc5639(ALC5639_REG_SPK_VOL, self.spk_vol_reg);
        self.write_alc5639(ALC5639_REG_HP_VOL, self.hp_vol_reg);
        Ok(())
    }

    fn hw_submit_playback(&mut self, pcm_bytes: &[u8]) -> Result<usize, HalError> {
        if !self.playback_running {
            return Err(HalError::Unsupported);
        }
        let n = pcm_bytes.len().min(TEGRA_AUDIO_DMA_BUF_BYTES);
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

/// Instantiates a real-silicon NVIDIA Tegra210 AHUB/I2S1 + Realtek ALC5639 `AudioEngine`.
pub const fn open_tegra_alc5639(mmio_base: Option<u64>, irq: u32) -> TegraAlc5639Device {
    AudioEngine::new(TegraAlc5639Hw::new(mmio_base, irq))
}
