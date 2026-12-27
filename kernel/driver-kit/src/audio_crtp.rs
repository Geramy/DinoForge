//! Shared Audio Engine CRTP Base Core (`AudioEngine<H: AudioHw>`).
//!
//! Unifies PCM stream lifecycle, volume/mute control, output routing, dual-DMIC noise
//! cancellation, cellular voice-call audio bridge state, and DMA ring telemetry across:
//! - Qualcomm LPASS GPR (`QcomGpr`), AMD HD Audio / ACP (`HdaAcp`), Apple Silicon MCA (`AppleMca`),
//!   and USB Audio Class (`UsbAudio`).
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;
use kernel_hal::HalError;

/// Hardware audio bus / transport topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioTransport {
    QcomGpr,
    HdaAcp,
    AppleMca,
    UsbAudio,
}

/// Active audio output route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioRoute {
    Speakers,
    Earpiece,
    Headphones,
    UsbC,
    Bluetooth,
    HdmiDp,
}

/// Linear PCM sample encoding format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcmFormat {
    S16Le,
    S24Le,
    S32Le,
    F32Le,
}

impl PcmFormat {
    #[inline]
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::S16Le => 2,
            Self::S24Le => 3,
            Self::S32Le | Self::F32Le => 4,
        }
    }

    #[inline]
    pub const fn bits_per_sample(self) -> u8 {
        match self {
            Self::S16Le => 16,
            Self::S24Le => 24,
            Self::S32Le | Self::F32Le => 32,
        }
    }
}

/// PCM stream direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioStreamDirection {
    Playback,
    Capture,
}

/// PCM stream lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioStreamState {
    Closed,
    Prepared,
    Running,
    Paused,
}

/// PCM stream configuration parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioStreamConfig {
    pub sample_rate: u32,
    pub channels: u8,
    pub format: PcmFormat,
    pub period_frames: u32,
}

impl AudioStreamConfig {
    pub const STEREO_48K_S16: Self = Self {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::S16Le,
        period_frames: 480,
    };

    #[inline]
    pub const fn frame_bytes(&self) -> usize {
        self.channels as usize * self.format.bytes_per_sample()
    }

    #[inline]
    pub const fn period_bytes(&self) -> usize {
        self.period_frames as usize * self.frame_bytes()
    }

    #[inline]
    pub const fn period_duration_us(&self) -> u32 {
        if self.sample_rate == 0 {
            return 0;
        }
        ((self.period_frames as u64 * 1_000_000) / self.sample_rate as u64) as u32
    }

    pub const fn validate(&self, max_sample_rate: u32) -> Result<(), HalError> {
        if self.sample_rate == 0
            || self.sample_rate > max_sample_rate
            || self.channels == 0
            || self.channels > 8
            || self.period_frames == 0
        {
            return Err(HalError::InvalidAlignment);
        }
        Ok(())
    }
}

/// Static hardware descriptor supplied by an audio leaf driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioChipDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub transport: AudioTransport,
    pub mmio_base: u64,
    pub irq: u32,
    pub max_sample_rate: u32,
    pub amp_count: u8,
    pub dmic_count: u8,
    pub firmware_path: &'static str,
    pub reg_knobs: &'static [(u32, u32)],
}

/// Dual-microphone noise cancellation / beamforming state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualMicNcState {
    pub enabled: bool,
    pub attenuation_db: u8,
    pub primary_gain_q8: u16,
    pub secondary_gain_q8: u16,
    pub processed_samples: u64,
}

impl DualMicNcState {
    pub const DEFAULT: Self = Self {
        enabled: false,
        attenuation_db: 18,
        primary_gain_q8: 256,
        secondary_gain_q8: 160,
        processed_samples: 0,
    };
}

/// Cellular / VoIP voice-call audio bridge state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceCallBridgeState {
    pub active: bool,
    pub modem_rate_hz: u32,
    pub tx_muted: bool,
    pub rx_volume_pct: u8,
    pub aec_enabled: bool,
    pub frames_bridged: u64,
}

impl VoiceCallBridgeState {
    pub const IDLE: Self = Self {
        active: false,
        modem_rate_hz: 16_000,
        tx_muted: false,
        rx_volume_pct: 80,
        aec_enabled: true,
        frames_bridged: 0,
    };
}

/// Audio DMA ring telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioDmaTelemetry {
    pub playback_frames: u64,
    pub capture_frames: u64,
    pub playback_underruns: u32,
    pub capture_overruns: u32,
    pub irq_count: u64,
    pub period_completions: u64,
}

/// Silicon-specific CRTP leaf trait for audio controllers.
pub trait AudioHw: DriverMeta {
    fn hw_descriptor(&self) -> AudioChipDescriptor;

    fn hw_init(&mut self) -> Result<(), HalError> {
        Ok(())
    }

    fn hw_configure_stream(
        &mut self,
        dir: AudioStreamDirection,
        cfg: AudioStreamConfig,
    ) -> Result<(), HalError>;

    fn hw_set_stream_running(
        &mut self,
        dir: AudioStreamDirection,
        running: bool,
    ) -> Result<(), HalError>;

    fn hw_set_route(&mut self, route: AudioRoute) -> Result<(), HalError>;

    fn hw_set_volume(&mut self, volume_pct: u8, muted: bool) -> Result<(), HalError>;

    fn hw_submit_playback(&mut self, pcm_bytes: &[u8]) -> Result<usize, HalError>;

    fn hw_read_capture(&mut self, out_bytes: &mut [u8]) -> Result<usize, HalError>;

    fn hw_set_dmic_nc(&mut self, _enabled: bool, _attenuation_db: u8) -> Result<(), HalError> {
        Ok(())
    }

    fn hw_set_voice_bridge(&mut self, _active: bool, _modem_rate_hz: u32) -> Result<(), HalError> {
        Ok(())
    }
}

/// Zero-cost CRTP Audio Base Engine (`AudioEngine<H>`).
pub struct AudioEngine<H: AudioHw> {
    pub hw: H,
    initialized: bool,
    route: AudioRoute,
    volume_pct: u8,
    muted: bool,
    playback_state: AudioStreamState,
    capture_state: AudioStreamState,
    playback_cfg: Option<AudioStreamConfig>,
    capture_cfg: Option<AudioStreamConfig>,
    dmic_nc: DualMicNcState,
    voice_call: VoiceCallBridgeState,
    telemetry: AudioDmaTelemetry,
}

impl<H: AudioHw> AudioEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            initialized: false,
            route: AudioRoute::Speakers,
            volume_pct: 75,
            muted: false,
            playback_state: AudioStreamState::Closed,
            capture_state: AudioStreamState::Closed,
            playback_cfg: None,
            capture_cfg: None,
            dmic_nc: DualMicNcState::DEFAULT,
            voice_call: VoiceCallBridgeState::IDLE,
            telemetry: AudioDmaTelemetry {
                playback_frames: 0,
                capture_frames: 0,
                playback_underruns: 0,
                capture_overruns: 0,
                irq_count: 0,
                period_completions: 0,
            },
        }
    }

    pub fn descriptor(&self) -> AudioChipDescriptor {
        self.hw.hw_descriptor()
    }

    pub fn init(&mut self) -> Result<(), HalError> {
        self.hw.hw_init()?;
        self.hw.hw_set_route(self.route)?;
        self.hw.hw_set_volume(self.volume_pct, self.muted)?;
        self.initialized = true;
        Ok(())
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn route(&self) -> AudioRoute {
        self.route
    }

    pub const fn volume_pct(&self) -> u8 {
        self.volume_pct
    }

    pub const fn is_muted(&self) -> bool {
        self.muted
    }

    pub const fn playback_state(&self) -> AudioStreamState {
        self.playback_state
    }

    pub const fn capture_state(&self) -> AudioStreamState {
        self.capture_state
    }

    pub const fn playback_config(&self) -> Option<AudioStreamConfig> {
        self.playback_cfg
    }

    pub const fn capture_config(&self) -> Option<AudioStreamConfig> {
        self.capture_cfg
    }

    pub const fn dmic_nc_state(&self) -> DualMicNcState {
        self.dmic_nc
    }

    pub const fn voice_call_state(&self) -> VoiceCallBridgeState {
        self.voice_call
    }

    pub const fn telemetry(&self) -> AudioDmaTelemetry {
        self.telemetry
    }

    pub fn set_route(&mut self, route: AudioRoute) -> Result<(), HalError> {
        self.hw.hw_set_route(route)?;
        self.route = route;
        Ok(())
    }

    pub fn set_volume(&mut self, volume_pct: u8) -> Result<u8, HalError> {
        let clamped = volume_pct.min(100);
        self.hw.hw_set_volume(clamped, self.muted)?;
        self.volume_pct = clamped;
        Ok(clamped)
    }

    pub fn set_mute(&mut self, muted: bool) -> Result<(), HalError> {
        self.hw.hw_set_volume(self.volume_pct, muted)?;
        self.muted = muted;
        Ok(())
    }

    pub fn prepare_playback(&mut self, cfg: AudioStreamConfig) -> Result<(), HalError> {
        let desc = self.hw.hw_descriptor();
        cfg.validate(desc.max_sample_rate)?;
        self.hw
            .hw_configure_stream(AudioStreamDirection::Playback, cfg)?;
        self.playback_cfg = Some(cfg);
        self.playback_state = AudioStreamState::Prepared;
        Ok(())
    }

    pub fn start_playback(&mut self) -> Result<(), HalError> {
        if !matches!(
            self.playback_state,
            AudioStreamState::Prepared | AudioStreamState::Paused
        ) {
            return Err(HalError::Unsupported);
        }
        self.hw
            .hw_set_stream_running(AudioStreamDirection::Playback, true)?;
        self.playback_state = AudioStreamState::Running;
        Ok(())
    }

    pub fn pause_playback(&mut self) -> Result<(), HalError> {
        if self.playback_state != AudioStreamState::Running {
            return Err(HalError::Unsupported);
        }
        self.hw
            .hw_set_stream_running(AudioStreamDirection::Playback, false)?;
        self.playback_state = AudioStreamState::Paused;
        Ok(())
    }

    pub fn stop_playback(&mut self) -> Result<(), HalError> {
        if self.playback_state == AudioStreamState::Closed {
            return Ok(());
        }
        self.hw
            .hw_set_stream_running(AudioStreamDirection::Playback, false)?;
        self.playback_state = AudioStreamState::Closed;
        Ok(())
    }

    pub fn prepare_capture(&mut self, cfg: AudioStreamConfig) -> Result<(), HalError> {
        let desc = self.hw.hw_descriptor();
        cfg.validate(desc.max_sample_rate)?;
        self.hw
            .hw_configure_stream(AudioStreamDirection::Capture, cfg)?;
        self.capture_cfg = Some(cfg);
        self.capture_state = AudioStreamState::Prepared;
        Ok(())
    }

    pub fn start_capture(&mut self) -> Result<(), HalError> {
        if !matches!(
            self.capture_state,
            AudioStreamState::Prepared | AudioStreamState::Paused
        ) {
            return Err(HalError::Unsupported);
        }
        self.hw
            .hw_set_stream_running(AudioStreamDirection::Capture, true)?;
        self.capture_state = AudioStreamState::Running;
        Ok(())
    }

    pub fn stop_capture(&mut self) -> Result<(), HalError> {
        if self.capture_state == AudioStreamState::Closed {
            return Ok(());
        }
        self.hw
            .hw_set_stream_running(AudioStreamDirection::Capture, false)?;
        self.capture_state = AudioStreamState::Closed;
        Ok(())
    }

    /// Writes interleaved PCM bytes to the active playback stream and returns frames submitted.
    pub fn write_pcm(&mut self, pcm_bytes: &[u8]) -> Result<u32, HalError> {
        if self.playback_state != AudioStreamState::Running {
            return Err(HalError::Unsupported);
        }
        let cfg = self.playback_cfg.ok_or(HalError::Unsupported)?;
        let fb = cfg.frame_bytes();
        if fb == 0 || pcm_bytes.len() % fb != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let written = self.hw.hw_submit_playback(pcm_bytes)?;
        let frames = (written / fb) as u32;
        self.telemetry.playback_frames = self.telemetry.playback_frames.saturating_add(frames as u64);
        Ok(frames)
    }

    /// Reads interleaved PCM bytes from the active capture stream and returns frames captured.
    pub fn read_pcm(&mut self, out_bytes: &mut [u8]) -> Result<u32, HalError> {
        if self.capture_state != AudioStreamState::Running {
            return Err(HalError::Unsupported);
        }
        let cfg = self.capture_cfg.ok_or(HalError::Unsupported)?;
        let fb = cfg.frame_bytes();
        if fb == 0 || out_bytes.len() % fb != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let read = self.hw.hw_read_capture(out_bytes)?;
        let frames = (read / fb) as u32;
        self.telemetry.capture_frames = self.telemetry.capture_frames.saturating_add(frames as u64);
        Ok(frames)
    }

    /// Records a DMA period interrupt completion and optional underrun/overrun events.
    pub fn record_dma_irq(&mut self, underrun: bool, overrun: bool) {
        self.telemetry.irq_count = self.telemetry.irq_count.saturating_add(1);
        self.telemetry.period_completions = self.telemetry.period_completions.saturating_add(1);
        if underrun {
            self.telemetry.playback_underruns = self.telemetry.playback_underruns.saturating_add(1);
        }
        if overrun {
            self.telemetry.capture_overruns = self.telemetry.capture_overruns.saturating_add(1);
        }
    }

    /// Enables or disables dual-DMIC noise cancellation (requires `dmic_count >= 2` to enable).
    pub fn set_dual_mic_nc(&mut self, enabled: bool, attenuation_db: u8) -> Result<(), HalError> {
        if enabled && self.hw.hw_descriptor().dmic_count < 2 {
            return Err(HalError::Unsupported);
        }
        let clamped_db = attenuation_db.min(36);
        self.hw.hw_set_dmic_nc(enabled, clamped_db)?;
        self.dmic_nc.enabled = enabled;
        self.dmic_nc.attenuation_db = clamped_db;
        Ok(())
    }

    /// Fixed-point `#![no_std]` dual-microphone ambient noise subtraction on 16-bit PCM frames.
    pub fn apply_dual_mic_subtract_i16(&mut self, primary: &mut [i16], secondary: &[i16]) {
        if !self.dmic_nc.enabled {
            return;
        }
        let n = primary.len().min(secondary.len());
        let p_gain = self.dmic_nc.primary_gain_q8 as i32;
        let s_gain = self.dmic_nc.secondary_gain_q8 as i32;
        for i in 0..n {
            let p = (primary[i] as i32 * p_gain) >> 8;
            let s = (secondary[i] as i32 * s_gain) >> 8;
            primary[i] = (p - s).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        }
        self.dmic_nc.processed_samples = self.dmic_nc.processed_samples.saturating_add(n as u64);
    }

    /// Starts the cellular / VoIP voice-call audio bridge at `modem_rate_hz` (`8000` / `16000` / `32000` / `48000`).
    pub fn start_voice_call(
        &mut self,
        modem_rate_hz: u32,
        aec_enabled: bool,
    ) -> Result<(), HalError> {
        if !matches!(modem_rate_hz, 8_000 | 16_000 | 32_000 | 48_000) {
            return Err(HalError::InvalidAlignment);
        }
        self.hw.hw_set_voice_bridge(true, modem_rate_hz)?;
        self.voice_call.active = true;
        self.voice_call.modem_rate_hz = modem_rate_hz;
        self.voice_call.aec_enabled = aec_enabled;
        Ok(())
    }

    pub fn stop_voice_call(&mut self) -> Result<(), HalError> {
        if !self.voice_call.active {
            return Ok(());
        }
        self.hw
            .hw_set_voice_bridge(false, self.voice_call.modem_rate_hz)?;
        self.voice_call.active = false;
        Ok(())
    }

    pub fn set_voice_tx_mute(&mut self, muted: bool) {
        self.voice_call.tx_muted = muted;
    }

    pub fn set_voice_rx_volume(&mut self, pct: u8) {
        self.voice_call.rx_volume_pct = pct.min(100);
    }

    pub fn record_voice_frames(&mut self, frames: u32) -> Result<(), HalError> {
        if !self.voice_call.active {
            return Err(HalError::Unsupported);
        }
        self.voice_call.frames_bridged = self.voice_call.frames_bridged.saturating_add(frames as u64);
        Ok(())
    }
}
