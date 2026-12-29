//! Audio PCM formats, stream configs, routing, and telemetry types.

use kernel_hal::HalError;

/// Hardware audio transport family.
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
