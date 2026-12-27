//! Universal Descriptor-Driven CRTP Audio Hardware Leaf (`UniversalAudioHw`) & Device Engine.

use crate::profiles::{
    AUDIO_REG_AMP_EN, AUDIO_REG_CAP_BYTES, AUDIO_REG_CAP_CFG, AUDIO_REG_CAP_CTL,
    AUDIO_REG_DMIC_NC_CTL, AUDIO_REG_PB_BYTES, AUDIO_REG_PB_CFG, AUDIO_REG_PB_CTL,
    AUDIO_REG_PB_DOORBELL, AUDIO_REG_ROUTE, AUDIO_REG_VOICE_CTL, AUDIO_REG_VOICE_RATE,
    AUDIO_REG_VOLUME, lookup_by_name,
};
use kernel_driver_kit::audio_crtp::{
    AudioChipDescriptor, AudioEngine, AudioHw, AudioRoute, AudioStreamConfig,
    AudioStreamDirection, AudioTransport, PcmFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Fixed zero-alloc staging ring capacity (bytes) for playback & capture DMA buffers.
pub const AUDIO_STAGING_BYTES: usize = 4096;

/// Concrete universal CRTP audio device engine.
pub type UniversalAudioDevice = AudioEngine<UniversalAudioHw>;

/// Descriptor-driven universal audio hardware leaf driver (`impl AudioHw`).
///
/// Operates identically in:
/// - **Live MMIO mode** (`mmio_virt: Some(virt_addr)`): performs volatile MMIO register writes
///   for all `reg_knobs`, stream config/start/stop, amp routing, volume/mute, DMIC NC, and voice bridge.
/// - **Detached / host-test mode** (`mmio_virt: None`): executes full state tracking and PCM staging
///   without touching hardware memory.
pub struct UniversalAudioHw {
    descriptor: &'static AudioChipDescriptor,
    mmio: Option<MmioRegion>,
    knobs_applied: usize,
    reg_writes: u64,
    active_amp_mask: u32,
    route: AudioRoute,
    volume_pct: u8,
    muted: bool,
    playback_cfg: Option<AudioStreamConfig>,
    capture_cfg: Option<AudioStreamConfig>,
    playback_running: bool,
    capture_running: bool,
    dmic_nc_enabled: bool,
    dmic_attenuation_db: u8,
    voice_bridge_active: bool,
    voice_modem_rate_hz: u32,
    playback_buf: [u8; AUDIO_STAGING_BYTES],
    playback_len: usize,
    capture_buf: [u8; AUDIO_STAGING_BYTES],
    capture_len: usize,
    capture_pos: usize,
}

impl DriverMeta for UniversalAudioHw {
    const NAME: &'static str = "audio-universal";
    const KIND: DriverKind = DriverKind::Audio;
}

impl UniversalAudioHw {
    /// Creates a new `UniversalAudioHw` driven by `descriptor` and an optional mapped MMIO base.
    pub const fn new(descriptor: &'static AudioChipDescriptor, mmio_virt: Option<u64>) -> Self {
        Self {
            descriptor,
            mmio: match mmio_virt {
                Some(addr) => Some(MmioRegion::new(addr)),
                None => None,
            },
            knobs_applied: 0,
            reg_writes: 0,
            active_amp_mask: 0,
            route: AudioRoute::Speakers,
            volume_pct: 75,
            muted: false,
            playback_cfg: None,
            capture_cfg: None,
            playback_running: false,
            capture_running: false,
            dmic_nc_enabled: false,
            dmic_attenuation_db: 0,
            voice_bridge_active: false,
            voice_modem_rate_hz: 0,
            playback_buf: [0u8; AUDIO_STAGING_BYTES],
            playback_len: 0,
            capture_buf: [0u8; AUDIO_STAGING_BYTES],
            capture_len: 0,
            capture_pos: 0,
        }
    }

    /// Creates a detached instance safe for unit tests and pre-MMIO bring-up.
    pub const fn new_detached(descriptor: &'static AudioChipDescriptor) -> Self {
        Self::new(descriptor, None)
    }

    /// Creates a live MMIO-attached instance targeting `mmio_virt`.
    pub const fn new_mmio(descriptor: &'static AudioChipDescriptor, mmio_virt: u64) -> Self {
        Self::new(descriptor, Some(mmio_virt))
    }

    pub const fn descriptor_ref(&self) -> &'static AudioChipDescriptor {
        self.descriptor
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn knobs_applied(&self) -> usize {
        self.knobs_applied
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    pub const fn active_amp_mask(&self) -> u32 {
        self.active_amp_mask
    }

    pub const fn is_playback_running(&self) -> bool {
        self.playback_running
    }

    pub const fn is_capture_running(&self) -> bool {
        self.capture_running
    }

    pub const fn dmic_nc_enabled(&self) -> bool {
        self.dmic_nc_enabled
    }

    pub const fn dmic_attenuation_db(&self) -> u8 {
        self.dmic_attenuation_db
    }

    pub const fn voice_bridge_active(&self) -> bool {
        self.voice_bridge_active
    }

    pub const fn voice_modem_rate_hz(&self) -> u32 {
        self.voice_modem_rate_hz
    }

    /// Returns the most recently submitted playback PCM bytes staged in the DMA buffer.
    pub fn last_playback_bytes(&self) -> &[u8] {
        &self.playback_buf[..self.playback_len]
    }

    /// Loads synthetic or DMA-captured PCM bytes into the capture staging buffer.
    pub fn inject_capture_pcm(&mut self, pcm: &[u8]) -> usize {
        let n = pcm.len().min(AUDIO_STAGING_BYTES);
        self.capture_buf[..n].copy_from_slice(&pcm[..n]);
        self.capture_len = n;
        self.capture_pos = 0;
        n
    }

    #[inline]
    fn write_reg(&mut self, offset: u32, val: u32) {
        if let Some(m) = self.mmio {
            m.write32(offset as u64, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    const fn transport_tag(transport: AudioTransport) -> u32 {
        match transport {
            AudioTransport::QcomGpr => 0x1000_0000,
            AudioTransport::HdaAcp => 0x2000_0000,
            AudioTransport::AppleMca => 0x3000_0000,
            AudioTransport::UsbAudio => 0x4000_0000,
        }
    }

    #[inline]
    const fn encode_stream_cfg(cfg: AudioStreamConfig) -> u32 {
        let fmt_bits: u32 = match cfg.format {
            PcmFormat::S16Le => 0,
            PcmFormat::S24Le => 1,
            PcmFormat::S32Le => 2,
            PcmFormat::F32Le => 3,
        };
        let rate_khz = (cfg.sample_rate / 1000) & 0xFFFF;
        ((cfg.channels as u32 & 0xF) << 24) | (fmt_bits << 20) | rate_khz
    }

    #[inline]
    const fn encode_route(route: AudioRoute) -> u32 {
        match route {
            AudioRoute::Speakers => 0x01,
            AudioRoute::Earpiece => 0x02,
            AudioRoute::Headphones => 0x03,
            AudioRoute::UsbC => 0x04,
            AudioRoute::Bluetooth => 0x05,
            AudioRoute::HdmiDp => 0x06,
        }
    }

    #[inline]
    const fn amp_mask_for_route(&self, route: AudioRoute) -> u32 {
        let full_mask = if self.descriptor.amp_count >= 32 {
            u32::MAX
        } else if self.descriptor.amp_count == 0 {
            0
        } else {
            (1u32 << self.descriptor.amp_count) - 1
        };
        match route {
            AudioRoute::Speakers => full_mask,
            AudioRoute::Earpiece => full_mask & 0x1,
            AudioRoute::Headphones | AudioRoute::UsbC | AudioRoute::Bluetooth | AudioRoute::HdmiDp => {
                0
            }
        }
    }
}

impl AudioHw for UniversalAudioHw {
    fn hw_descriptor(&self) -> AudioChipDescriptor {
        *self.descriptor
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        let knobs = self.descriptor.reg_knobs;
        let mut i = 0;
        while i < knobs.len() {
            let (off, val) = knobs[i];
            self.write_reg(off, val);
            i += 1;
        }
        self.knobs_applied = knobs.len();
        self.active_amp_mask = self.amp_mask_for_route(self.route);
        self.write_reg(AUDIO_REG_AMP_EN, self.active_amp_mask);
        Ok(())
    }

    fn hw_configure_stream(
        &mut self,
        dir: AudioStreamDirection,
        cfg: AudioStreamConfig,
    ) -> Result<(), HalError> {
        let encoded = Self::transport_tag(self.descriptor.transport) | Self::encode_stream_cfg(cfg);
        match dir {
            AudioStreamDirection::Playback => {
                self.playback_cfg = Some(cfg);
                self.write_reg(AUDIO_REG_PB_CFG, encoded);
            }
            AudioStreamDirection::Capture => {
                self.capture_cfg = Some(cfg);
                self.write_reg(AUDIO_REG_CAP_CFG, encoded);
            }
        }
        Ok(())
    }

    fn hw_set_stream_running(
        &mut self,
        dir: AudioStreamDirection,
        running: bool,
    ) -> Result<(), HalError> {
        let ctl_val = if running {
            Self::transport_tag(self.descriptor.transport) | 0x0000_0001
        } else {
            0
        };
        match dir {
            AudioStreamDirection::Playback => {
                self.playback_running = running;
                self.write_reg(AUDIO_REG_PB_CTL, ctl_val);
            }
            AudioStreamDirection::Capture => {
                self.capture_running = running;
                self.write_reg(AUDIO_REG_CAP_CTL, ctl_val);
            }
        }
        Ok(())
    }

    fn hw_set_route(&mut self, route: AudioRoute) -> Result<(), HalError> {
        self.route = route;
        let amp_mask = self.amp_mask_for_route(route);
        self.active_amp_mask = amp_mask;
        let route_val = Self::transport_tag(self.descriptor.transport) | Self::encode_route(route);
        self.write_reg(AUDIO_REG_ROUTE, route_val);
        self.write_reg(AUDIO_REG_AMP_EN, amp_mask);
        Ok(())
    }

    fn hw_set_volume(&mut self, volume_pct: u8, muted: bool) -> Result<(), HalError> {
        let clamped = volume_pct.min(100);
        self.volume_pct = clamped;
        self.muted = muted;
        let mute_bit = if muted { 1u32 << 31 } else { 0 };
        // Scale 0..=100% into a 16-bit Q15-like linear codec gain word (0..=0x7FFF)
        let gain_q15 = ((clamped as u32) * 0x7FFF) / 100;
        self.write_reg(AUDIO_REG_VOLUME, mute_bit | ((clamped as u32) << 16) | gain_q15);
        Ok(())
    }

    fn hw_submit_playback(&mut self, pcm_bytes: &[u8]) -> Result<usize, HalError> {
        if !self.playback_running {
            return Err(HalError::Unsupported);
        }
        let n = pcm_bytes.len().min(AUDIO_STAGING_BYTES);
        self.playback_buf[..n].copy_from_slice(&pcm_bytes[..n]);
        self.playback_len = n;
        self.write_reg(AUDIO_REG_PB_BYTES, n as u32);
        self.write_reg(AUDIO_REG_PB_DOORBELL, 1);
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
            self.write_reg(AUDIO_REG_CAP_BYTES, n as u32);
        }
        Ok(n)
    }

    fn hw_set_dmic_nc(&mut self, enabled: bool, attenuation_db: u8) -> Result<(), HalError> {
        self.dmic_nc_enabled = enabled;
        self.dmic_attenuation_db = attenuation_db;
        let val = ((enabled as u32) << 16)
            | ((attenuation_db as u32) << 8)
            | (self.descriptor.dmic_count as u32);
        self.write_reg(AUDIO_REG_DMIC_NC_CTL, val);
        Ok(())
    }

    fn hw_set_voice_bridge(&mut self, active: bool, modem_rate_hz: u32) -> Result<(), HalError> {
        self.voice_bridge_active = active;
        self.voice_modem_rate_hz = modem_rate_hz;
        let ctl = if active {
            Self::transport_tag(self.descriptor.transport) | 0x0000_0001
        } else {
            0
        };
        self.write_reg(AUDIO_REG_VOICE_RATE, modem_rate_hz);
        self.write_reg(AUDIO_REG_VOICE_CTL, ctl);
        Ok(())
    }
}

/// Instantiates a `UniversalAudioDevice` from a static `AudioChipDescriptor`.
pub const fn open_audio_device(
    descriptor: &'static AudioChipDescriptor,
    mmio_virt: Option<u64>,
) -> UniversalAudioDevice {
    AudioEngine::new(UniversalAudioHw::new(descriptor, mmio_virt))
}

/// Looks up a chip descriptor by profile name and instantiates a `UniversalAudioDevice`.
pub fn open_audio_by_name(name: &str, mmio_virt: Option<u64>) -> Option<UniversalAudioDevice> {
    let desc = lookup_by_name(name)?;
    Some(open_audio_device(desc, mmio_virt))
}
