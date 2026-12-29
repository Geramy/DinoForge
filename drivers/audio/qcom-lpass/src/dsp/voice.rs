use super::ring::*;
use crate::gpr::AudioOutputRoute;
use kernel_hal::HalError;

/// Cellular voice codec rate supported by SM7635 M7635 modem + LPASS VOICE service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceCodec {
    /// 8 kHz Narrowband AMR.
    AmrNb8k,
    /// 16 kHz Wideband AMR (HD Voice).
    AmrWb16k,
    /// 16 kHz Enhanced Voice Services (EVS).
    Evs16k,
}

impl VoiceCodec {
    pub const fn sample_rate_hz(self) -> u32 {
        match self {
            Self::AmrNb8k => 8_000,
            Self::AmrWb16k | Self::Evs16k => 16_000,
        }
    }

    /// Decimation / interpolation ratio relative to 48 kHz LPASS hardware rate.
    pub const fn ratio_to_48k(self) -> usize {
        match self {
            Self::AmrNb8k => 6,
            Self::AmrWb16k | Self::Evs16k => 3,
        }
    }

    pub const fn codec_id(self) -> u32 {
        match self {
            Self::AmrNb8k => 0x0001_0008,
            Self::AmrWb16k => 0x0001_0016,
            Self::Evs16k => 0x0002_0016,
        }
    }
}

/// Cellular Voice Call Audio Bridge (`VoiceCallAudioPath`).
///
/// Routes 48 kHz primary mic TX (downsampled to 8/16 kHz) to the modem and upsamples 8/16 kHz
/// modem RX voice PCM to 48 kHz earpiece or speakerphone output, with acoustic echo attenuation
/// (adaptive linear echo cancellation + residual double-talk attenuation).
pub struct VoiceCallAudioPath {
    active: bool,
    codec: VoiceCodec,
    route: AudioOutputRoute,
    echo_attenuation_enabled: bool,
    /// Adaptive 8-tap echo path canceller operating at codec rate (8 or 16 kHz).
    aec_weights: [i32; 8],
    far_end_hist: [i32; 8],
    last_rx_sample: i16,
    far_end_env: u32,
    near_end_env: u32,
    /// Most recent modem TX encoded frame (8/16 kHz mono).
    tx_modem_buf: [i16; VOICE_FRAME_MAX_SAMPLES],
    tx_modem_len: usize,
    voice_period_irqs: u64,
}

impl VoiceCallAudioPath {
    pub const fn new() -> Self {
        Self {
            active: false,
            codec: VoiceCodec::AmrWb16k,
            route: AudioOutputRoute::Earpiece,
            echo_attenuation_enabled: true,
            aec_weights: [0i32; 8],
            far_end_hist: [0i32; 8],
            last_rx_sample: 0,
            far_end_env: 0,
            near_end_env: 0,
            tx_modem_buf: [0i16; VOICE_FRAME_MAX_SAMPLES],
            tx_modem_len: 0,
            voice_period_irqs: 0,
        }
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }

    pub const fn codec(&self) -> VoiceCodec {
        self.codec
    }

    pub const fn route(&self) -> AudioOutputRoute {
        self.route
    }

    pub const fn voice_period_irqs(&self) -> u64 {
        self.voice_period_irqs
    }

    pub fn start(&mut self, codec: VoiceCodec, route: AudioOutputRoute) {
        self.active = true;
        self.codec = codec;
        self.route = route;
        self.aec_weights = [0i32; 8];
        self.far_end_hist = [0i32; 8];
        self.last_rx_sample = 0;
        self.far_end_env = 0;
        self.near_end_env = 0;
        self.tx_modem_len = 0;
    }

    pub fn stop(&mut self) {
        self.active = false;
        self.tx_modem_len = 0;
    }

    pub fn set_echo_attenuation(&mut self, enabled: bool) {
        self.echo_attenuation_enabled = enabled;
    }

    pub fn last_tx_modem_frame(&self) -> &[i16] {
        &self.tx_modem_buf[..self.tx_modem_len]
    }

    /// Upsamples modem RX voice PCM (8 or 16 kHz mono) to 48 kHz stereo PCM frames
    /// and pushes them into `playback_ring`, while recording far-end reference for AEC.
    pub fn process_modem_rx(
        &mut self,
        modem_rx: &[i16],
        playback_ring: &mut PcmDmaRing<DMA_RING_FRAMES>,
    ) -> Result<usize, HalError> {
        if !self.active {
            return Err(HalError::Unsupported);
        }
        let ratio = self.codec.ratio_to_48k();
        let mut pushed = 0usize;
        for &s in modem_rx {
            // Update far-end envelope detector (leaky IIR)
            let mag = (s as i32).unsigned_abs();
            self.far_end_env = (self.far_end_env * 7 + mag) / 8;

            // Linear interpolation from last_rx_sample -> s across `ratio` 48 kHz frames
            let prev = self.last_rx_sample as i32;
            let curr = s as i32;
            for step in 1..=ratio {
                let interp = prev + ((curr - prev) * (step as i32)) / (ratio as i32);
                // Shift 16-bit voice sample into 24-bit ring headroom (<< 8)
                let s24 = interp << 8;
                let (l, r) = match self.route {
                    AudioOutputRoute::Earpiece => (s24, 0),
                    AudioOutputRoute::StereoSpeakers | AudioOutputRoute::UsbC => (s24, s24),
                };
                if playback_ring.push_frame(l, r) {
                    pushed += 1;
                }
            }
            self.last_rx_sample = s;
        }
        Ok(pushed)
    }

    /// Downsamples 48 kHz primary mic TX to codec rate (8/16 kHz), applies adaptive acoustic echo
    /// cancellation + residual echo suppression against `far_end_rx_ref`, and emits modem TX PCM.
    pub fn process_mic_tx(
        &mut self,
        mic_48k: &[i16],
        far_end_rx_ref: &[i16],
        out_modem_tx: &mut [i16],
    ) -> Result<usize, HalError> {
        if !self.active {
            return Err(HalError::Unsupported);
        }
        let ratio = self.codec.ratio_to_48k();
        let max_out = (mic_48k.len() / ratio)
            .min(out_modem_tx.len())
            .min(VOICE_FRAME_MAX_SAMPLES);

        for idx in 0..max_out {
            // Anti-aliasing boxcar decimation across `ratio` samples
            let mut acc: i32 = 0;
            for j in 0..ratio {
                acc += mic_48k[idx * ratio + j] as i32;
            }
            let decimated = acc / (ratio as i32);
            let far = if idx < far_end_rx_ref.len() {
                far_end_rx_ref[idx] as i32
            } else {
                0
            };

            let processed = if self.echo_attenuation_enabled {
                self.cancel_echo_sample(decimated, far)
            } else {
                decimated
            };

            let clamped = processed.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            out_modem_tx[idx] = clamped;
            self.tx_modem_buf[idx] = clamped;
        }
        self.tx_modem_len = max_out;
        self.voice_period_irqs = self.voice_period_irqs.saturating_add(1);
        Ok(max_out)
    }

    fn cancel_echo_sample(&mut self, mic_sample: i32, far_sample: i32) -> i32 {
        let mut k = 7;
        while k > 0 {
            self.far_end_hist[k] = self.far_end_hist[k - 1];
            k -= 1;
        }
        self.far_end_hist[0] = far_sample;

        let mut echo_pred: i64 = 0;
        let mut energy: i64 = 4096;
        for i in 0..8 {
            let f = self.far_end_hist[i] as i64;
            echo_pred += (self.aec_weights[i] as i64) * f;
            energy += f * f;
        }
        let residual = mic_sample - ((echo_pred >> 15) as i32);

        // Update echo path weights (step size 0.25 -> 8192 in Q15)
        for i in 0..8 {
            let num = 8192i64 * (residual as i64) * (self.far_end_hist[i] as i64);
            let delta = (num / energy) as i32;
            self.aec_weights[i] = self.aec_weights[i]
                .saturating_add(delta)
                .clamp(-65_536, 65_536);
        }

        // Residual nonlinear echo attenuation (stronger in speakerphone mode)
        let res_mag = residual.unsigned_abs();
        let far_mag = far_sample.unsigned_abs();
        self.near_end_env = (self.near_end_env * 7 + res_mag) / 8;
        self.far_end_env = (self.far_end_env * 7 + far_mag) / 8;

        if self.far_end_env > 512 && self.near_end_env * 2 < self.far_end_env {
            // Far-end single-talk dominant: apply -12 dB (1/4) residual echo suppression
            residual / 4
        } else {
            residual
        }
    }
}

/// Converts attenuation in tenths of dB (`-960..=0`, i.e., -96.0 dB to 0.0 dB) into a Q15
/// linear gain multiplier (`0..=32768`).
pub fn db_tenths_to_q15(db_tenths: i16) -> i32 {
    if db_tenths >= 0 {
        return 32_768;
    }
    if db_tenths <= -960 {
        return 0;
    }
    // Each -6.0 dB halves amplitude; handle integer 6 dB steps + fine 0.5 dB table.
    let atten = (-db_tenths) as u32;
    let shifts = atten / 60;
    if shifts >= 16 {
        return 0;
    }
    let rem = (atten % 60) as usize; // 0..59 tenths of dB
    // 12-entry lookup table for 0.0, -0.5, -1.0, ..., -5.5 dB in Q15
    const FINE_Q15: [i32; 12] = [
        32_768, //  0.0 dB
        30_935, // -0.5 dB
        29_205, // -1.0 dB
        27_571, // -1.5 dB
        26_029, // -2.0 dB
        24_573, // -2.5 dB
        23_198, // -3.0 dB
        21_900, // -3.5 dB
        20_675, // -4.0 dB
        19_519, // -4.5 dB
        18_427, // -5.0 dB
        17_396, // -5.5 dB
    ];
    let idx = (rem / 5).min(11);
    FINE_Q15[idx] >> shifts
}

/// Converts microphone gain in tenths of dB (`-120..=360`) into a Q12 multiplier (`4096 == 0 dB`).
pub fn mic_gain_db_tenths_to_q12(db_tenths: i16) -> i32 {
    let clamped = db_tenths.clamp(-120, 360);
    if clamped <= 0 {
        return db_tenths_to_q15(clamped) >> 3;
    }
    // Positive gain: each +6.0 dB doubles amplitude.
    let boosts = (clamped as u32) / 60;
    let rem = ((clamped as u32) % 60) as usize;
    // 12-entry boost table for 0.0, +0.5, ..., +5.5 dB in Q12
    const BOOST_Q12: [i32; 12] = [
        4096, 4339, 4596, 4868, 5157, 5462, 5786, 6129, 6492, 6876, 7284, 7715,
    ];
    let idx = (rem / 5).min(11);
    (BOOST_Q12[idx] << boosts).min(262_144)
}

