//! LPASS PCM DMA rings, fixed-point NLMS dual-mic noise canceller, cellular
//! voice call bridge (`VoiceCallAudioPath`), gain math, and CRTP `AudioEngine<H>`.

use crate::gpr::{
    APM_CMD_GRAPH_OPEN, APM_CMD_GRAPH_START, AUDPROC_CMD_SET_MIC_GAIN, AUDPROC_CMD_SET_MUTE,
    AUDPROC_CMD_SET_NS_MODE, AUDPROC_CMD_SET_ROUTE, AUDPROC_CMD_SET_VOLUME, AudioHw,
    AudioOutputRoute, DmaIrqStatus, GprPacket, GprService, MicSource, PcmSampleFormat,
    QcomLpassHw, VOICE_CMD_SET_CODEC, VOICE_CMD_SET_ECNS, VOICE_CMD_START_CALL,
    VOICE_CMD_STOP_CALL, WsaAmpState,
};
use kernel_hal::HalError;

/// Audio timing and DMA ring geometry (48 kHz native LPASS audio rate).
pub const LPASS_SAMPLE_RATE_HZ: u32 = 48_000;
pub const DMA_RING_FRAMES: usize = 2048;
pub const DMA_DEFAULT_PERIOD_FRAMES: usize = 240; // 5 ms @ 48 kHz
pub const VOICE_FRAME_MAX_SAMPLES: usize = 320; // 20 ms @ 16 kHz WB-AMR / EVS

/// Fixed-capacity zero-alloc stereo PCM DMA ring buffer (24-bit signed internal headroom).
pub struct PcmDmaRing<const FRAMES: usize> {
    left: [i32; FRAMES],
    right: [i32; FRAMES],
    head: usize,
    tail: usize,
    count: usize,
    period_frames: usize,
    frames_since_irq: usize,
    period_irq_pending: bool,
    total_frames_transferred: u64,
    xruns: u32,
}

impl<const FRAMES: usize> PcmDmaRing<FRAMES> {
    pub const fn new(period_frames: usize) -> Self {
        Self {
            left: [0i32; FRAMES],
            right: [0i32; FRAMES],
            head: 0,
            tail: 0,
            count: 0,
            period_frames,
            frames_since_irq: 0,
            period_irq_pending: false,
            total_frames_transferred: 0,
            xruns: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        FRAMES
    }

    pub const fn available_frames(&self) -> usize {
        self.count
    }

    pub const fn free_frames(&self) -> usize {
        FRAMES - self.count
    }

    pub const fn period_irq_pending(&self) -> bool {
        self.period_irq_pending
    }

    pub const fn total_frames(&self) -> u64 {
        self.total_frames_transferred
    }

    pub const fn xruns(&self) -> u32 {
        self.xruns
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
        self.frames_since_irq = 0;
        self.period_irq_pending = false;
    }

    pub fn acknowledge_period_irq(&mut self) -> bool {
        let was = self.period_irq_pending;
        self.period_irq_pending = false;
        was
    }

    /// Pushes one stereo frame `(l, r)`. Returns `false` if ring is full (increments xruns).
    pub fn push_frame(&mut self, l: i32, r: i32) -> bool {
        if self.count >= FRAMES {
            self.xruns = self.xruns.saturating_add(1);
            return false;
        }
        self.left[self.head] = l;
        self.right[self.head] = r;
        self.head = (self.head + 1) % FRAMES;
        self.count += 1;
        true
    }

    /// Pops one stereo frame `(l, r)` as DMA consumes/delivers it and updates period IRQ state.
    pub fn pop_frame(&mut self) -> Option<(i32, i32)> {
        if self.count == 0 {
            return None;
        }
        let l = self.left[self.tail];
        let r = self.right[self.tail];
        self.tail = (self.tail + 1) % FRAMES;
        self.count -= 1;
        self.total_frames_transferred = self.total_frames_transferred.saturating_add(1);
        self.frames_since_irq += 1;
        if self.period_frames > 0 && self.frames_since_irq >= self.period_frames {
            self.frames_since_irq -= self.period_frames;
            self.period_irq_pending = true;
        }
        Some((l, r))
    }

    /// Marks `frames` as newly captured by WRDMA so capture period IRQ fires cleanly.
    pub fn account_capture_period(&mut self, frames: usize) {
        self.total_frames_transferred = self.total_frames_transferred.saturating_add(frames as u64);
        self.frames_since_irq += frames;
        if self.period_frames > 0 && self.frames_since_irq >= self.period_frames {
            self.frames_since_irq %= self.period_frames;
            self.period_irq_pending = true;
        }
    }
}

/// Fixed-point 8-tap Normalized LMS (NLMS) Dual-Mic Noise Subtractor / Beamformer.
///
/// Primary bottom microphone (`MicPrimaryBottom`) captures `speech + ambient_noise`.
/// Secondary top microphone (`MicSecondaryTop`) captures `ambient_noise` reference.
/// The adaptive FIR filter estimates the acoustic coupling from secondary -> primary and
/// subtracts correlated ambient noise in real time using pure integer Q15 arithmetic.
pub struct DualMicNoiseCanceller {
    /// Adaptive FIR filter weights in Q15 (`32768 == 1.0`).
    weights: [i32; 8],
    /// Secondary microphone delay line.
    ref_hist: [i32; 8],
    /// Step size mu in Q15 (default ~0.25 -> `8192`).
    mu_q15: i32,
    /// Regularization floor to prevent division blowup during silence.
    reg_floor: i64,
    pub enabled: bool,
}

impl DualMicNoiseCanceller {
    pub const fn new() -> Self {
        Self {
            weights: [0i32; 8],
            ref_hist: [0i32; 8],
            mu_q15: 8192, // 0.25
            reg_floor: 4096,
            enabled: true,
        }
    }

    pub fn reset(&mut self) {
        self.weights = [0i32; 8];
        self.ref_hist = [0i32; 8];
    }

    pub const fn weights(&self) -> &[i32; 8] {
        &self.weights
    }

    /// Processes a single pair `(primary_bottom, secondary_top)` and returns noise-reduced speech.
    pub fn process_sample(&mut self, primary: i16, secondary: i16) -> i16 {
        if !self.enabled {
            return primary;
        }
        // Shift reference delay line
        let mut i = 7;
        while i > 0 {
            self.ref_hist[i] = self.ref_hist[i - 1];
            i -= 1;
        }
        self.ref_hist[0] = secondary as i32;

        // Predict correlated noise: y = sum(w[k] * x[k]) >> 15
        let mut pred: i64 = 0;
        let mut energy: i64 = self.reg_floor;
        for k in 0..8 {
            let x = self.ref_hist[k] as i64;
            pred += (self.weights[k] as i64) * x;
            energy += x * x;
        }
        let noise_est = (pred >> 15) as i32;
        let err = (primary as i32) - noise_est;

        // NLMS weight update: w[k] += (mu * err * x[k]) / energy
        for k in 0..8 {
            let num = (self.mu_q15 as i64) * (err as i64) * (self.ref_hist[k] as i64);
            let delta = (num / energy) as i32;
            let updated = self.weights[k].saturating_add(delta);
            // Clamp weights to [-2.0, +2.0] in Q15 to guarantee BIBO stability
            self.weights[k] = updated.clamp(-65_536, 65_536);
        }

        err.clamp(i16::MIN as i32, i16::MAX as i32) as i16
    }

    /// Processes paired slices of primary and secondary samples into `out`.
    pub fn process_block(&mut self, primary: &[i16], secondary: &[i16], out: &mut [i16]) -> usize {
        let n = primary.len().min(secondary.len()).min(out.len());
        for i in 0..n {
            out[i] = self.process_sample(primary[i], secondary[i]);
        }
        n
    }
}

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

/// CRTP Audio Engine (`AudioEngine<H: AudioHw>`) owning DMA rings, volume/routing, dual-mic
/// noise cancellation, and cellular voice call audio bridging.
pub struct AudioEngine<H: AudioHw> {
    pub hw: H,
    playback_ring: PcmDmaRing<DMA_RING_FRAMES>,
    capture_ring: PcmDmaRing<DMA_RING_FRAMES>,
    noise_canceller: DualMicNoiseCanceller,
    pub voice_path: VoiceCallAudioPath,
    output_route: AudioOutputRoute,
    mic_source: MicSource,
    format: PcmSampleFormat,
    volume_db_tenths: i16,
    muted: bool,
    mic_gain_db_tenths: i16,
    next_gpr_token: u32,
    wakeup_count: u64,
}

impl<H: AudioHw> AudioEngine<H> {
    pub fn new(hw: H) -> Self {
        Self {
            hw,
            playback_ring: PcmDmaRing::new(DMA_DEFAULT_PERIOD_FRAMES),
            capture_ring: PcmDmaRing::new(DMA_DEFAULT_PERIOD_FRAMES),
            noise_canceller: DualMicNoiseCanceller::new(),
            voice_path: VoiceCallAudioPath::new(),
            output_route: AudioOutputRoute::StereoSpeakers,
            mic_source: MicSource::DualBeamform,
            format: PcmSampleFormat::Pcm16,
            volume_db_tenths: 0,
            muted: false,
            mic_gain_db_tenths: 0,
            next_gpr_token: 1,
            wakeup_count: 0,
        }
    }

    pub fn init(&mut self) -> Result<(), HalError> {
        self.hw.hw_init()?;
        self.hw
            .hw_set_wsa_amps(WsaAmpState::for_route(self.output_route))?;
        self.hw
            .hw_configure_dma(self.format, DMA_DEFAULT_PERIOD_FRAMES, true, true)?;
        // Open & start LPASS APM audio graph
        self.send_gpr_cmd(
            GprService::Apm,
            APM_CMD_GRAPH_OPEN,
            &LPASS_SAMPLE_RATE_HZ.to_le_bytes(),
        )?;
        self.send_gpr_cmd(GprService::Apm, APM_CMD_GRAPH_START, &[])?;
        Ok(())
    }

    fn alloc_token(&mut self) -> u32 {
        let tok = self.next_gpr_token;
        self.next_gpr_token = self.next_gpr_token.wrapping_add(1).max(1);
        tok
    }

    pub fn send_gpr_cmd(
        &mut self,
        service: GprService,
        opcode: u32,
        payload: &[u8],
    ) -> Result<GprPacket, HalError> {
        let tok = self.alloc_token();
        let pkt = GprPacket::new(service, opcode, tok, payload)?;
        self.hw.hw_send_gpr(&pkt)?;
        Ok(pkt)
    }

    pub const fn output_route(&self) -> AudioOutputRoute {
        self.output_route
    }

    pub const fn mic_source(&self) -> MicSource {
        self.mic_source
    }

    pub const fn volume_db_tenths(&self) -> i16 {
        self.volume_db_tenths
    }

    pub const fn is_muted(&self) -> bool {
        self.muted
    }

    pub const fn mic_gain_db_tenths(&self) -> i16 {
        self.mic_gain_db_tenths
    }

    pub const fn wakeup_count(&self) -> u64 {
        self.wakeup_count
    }

    pub const fn playback_ring(&self) -> &PcmDmaRing<DMA_RING_FRAMES> {
        &self.playback_ring
    }

    pub const fn capture_ring(&self) -> &PcmDmaRing<DMA_RING_FRAMES> {
        &self.capture_ring
    }

    pub fn set_sample_format(&mut self, format: PcmSampleFormat) -> Result<(), HalError> {
        self.format = format;
        self.hw
            .hw_configure_dma(self.format, DMA_DEFAULT_PERIOD_FRAMES, true, true)
    }

    /// Sets playback volume in tenths of dB (`-960..=0`, e.g. `-60` = -6.0 dB).
    pub fn set_volume_db(&mut self, db_tenths: i16) -> Result<(), HalError> {
        self.volume_db_tenths = db_tenths.clamp(-960, 0);
        let q15 = db_tenths_to_q15(self.volume_db_tenths) as u32;
        self.send_gpr_cmd(
            GprService::AudProc,
            AUDPROC_CMD_SET_VOLUME,
            &q15.to_le_bytes(),
        )?;
        Ok(())
    }

    pub fn set_mute(&mut self, muted: bool) -> Result<(), HalError> {
        self.muted = muted;
        let val = if muted { 1u32 } else { 0u32 };
        self.send_gpr_cmd(
            GprService::AudProc,
            AUDPROC_CMD_SET_MUTE,
            &val.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Switches audio output routing (`Earpiece`, `StereoSpeakers`, `UsbC`) and updates
    /// `WSA883x/WSA884x` smart speaker amplifier enables (`wsa_spkr_en1`/`en2`).
    pub fn set_output_route(&mut self, route: AudioOutputRoute) -> Result<(), HalError> {
        self.output_route = route;
        let wsa = WsaAmpState::for_route(route);
        self.hw.hw_set_wsa_amps(wsa)?;
        let route_id: u32 = match route {
            AudioOutputRoute::Earpiece => 1,
            AudioOutputRoute::StereoSpeakers => 2,
            AudioOutputRoute::UsbC => 3,
        };
        self.send_gpr_cmd(
            GprService::AudProc,
            AUDPROC_CMD_SET_ROUTE,
            &route_id.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Sets microphone capture source (`MicPrimaryBottom`, `MicSecondaryTop`, or `DualBeamform`).
    pub fn set_mic_source(&mut self, source: MicSource) -> Result<(), HalError> {
        self.mic_source = source;
        self.noise_canceller.enabled = matches!(source, MicSource::DualBeamform);
        let mode: u32 = match source {
            MicSource::MicPrimaryBottom => 1,
            MicSource::MicSecondaryTop => 2,
            MicSource::DualBeamform => 3,
        };
        self.send_gpr_cmd(
            GprService::AudProc,
            AUDPROC_CMD_SET_NS_MODE,
            &mode.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Sets microphone gain in tenths of dB (`-120..=360`, i.e., -12.0 dB to +36.0 dB).
    pub fn set_mic_gain_db(&mut self, db_tenths: i16) -> Result<(), HalError> {
        self.mic_gain_db_tenths = db_tenths.clamp(-120, 360);
        let q12 = mic_gain_db_tenths_to_q12(self.mic_gain_db_tenths) as u32;
        self.send_gpr_cmd(
            GprService::AudProc,
            AUDPROC_CMD_SET_MIC_GAIN,
            &q12.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Queues 48 kHz 16-bit stereo interleaved PCM frames (`[L0, R0, L1, R1, ...]`) into the
    /// playback DMA ring with software volume/mute scaling applied.
    pub fn play_pcm_frames(&mut self, interleaved_lr: &[i16]) -> Result<usize, HalError> {
        if interleaved_lr.len() % 2 != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let gain_q15 = if self.muted {
            0
        } else {
            db_tenths_to_q15(self.volume_db_tenths)
        };
        let mut written = 0usize;
        for pair in interleaved_lr.chunks_exact(2) {
            let l = (((pair[0] as i32) * gain_q15) >> 15) << 8;
            let r = (((pair[1] as i32) * gain_q15) >> 15) << 8;
            if !self.playback_ring.push_frame(l, r) {
                break;
            }
            written += 1;
        }
        Ok(written)
    }

    /// Queues 48 kHz 24-bit signed stereo interleaved PCM frames into the playback DMA ring.
    pub fn play_pcm24_frames(&mut self, interleaved_lr: &[i32]) -> Result<usize, HalError> {
        if interleaved_lr.len() % 2 != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let gain_q15 = if self.muted {
            0
        } else {
            db_tenths_to_q15(self.volume_db_tenths)
        };
        let mut written = 0usize;
        for pair in interleaved_lr.chunks_exact(2) {
            let l24 = pair[0].clamp(-8_388_608, 8_388_607);
            let r24 = pair[1].clamp(-8_388_608, 8_388_607);
            let l = (((l24 as i64) * (gain_q15 as i64)) >> 15) as i32;
            let r = (((r24 as i64) * (gain_q15 as i64)) >> 15) as i32;
            if !self.playback_ring.push_frame(l, r) {
                break;
            }
            written += 1;
        }
        Ok(written)
    }

    /// Advances playback DMA by consuming up to `out_lr.len() / 2` stereo 16-bit frames from
    /// the ring (emulating LPASS LPAIF RDMA hardware drain) and updating period completion IRQs.
    pub fn drain_playback_dma_16(&mut self, out_lr: &mut [i16]) -> usize {
        let max_frames = out_lr.len() / 2;
        let mut drained = 0usize;
        for i in 0..max_frames {
            let Some((l, r)) = self.playback_ring.pop_frame() else {
                break;
            };
            out_lr[i * 2] = (l >> 8).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            out_lr[i * 2 + 1] = (r >> 8).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            drained += 1;
        }
        drained
    }

    /// Ingests raw 48 kHz samples from the dual PDM/DMIC hardware capture DMA
    /// (`MicPrimaryBottom` + `MicSecondaryTop`), runs gain & dual-mic noise subtraction,
    /// and pushes processed frames into the capture DMA ring.
    pub fn ingest_dual_mic_dma(&mut self, primary_bottom: &[i16], secondary_top: &[i16]) -> usize {
        let n = primary_bottom.len().min(secondary_top.len());
        let gain_q12 = mic_gain_db_tenths_to_q12(self.mic_gain_db_tenths);
        let mut ingested = 0usize;
        for i in 0..n {
            let p = primary_bottom[i];
            let s = secondary_top[i];
            let selected = match self.mic_source {
                MicSource::MicPrimaryBottom => p,
                MicSource::MicSecondaryTop => s,
                MicSource::DualBeamform => self.noise_canceller.process_sample(p, s),
            };
            let gained =
                (((selected as i32) * gain_q12) >> 12).clamp(i16::MIN as i32, i16::MAX as i32);
            if !self.capture_ring.push_frame(gained, s as i32) {
                break;
            }
            ingested += 1;
        }
        if ingested > 0 {
            self.capture_ring.account_capture_period(ingested);
        }
        ingested
    }

    /// Reads captured 48 kHz mono/processed PCM frames out of the capture DMA ring.
    pub fn capture_pcm_frames(&mut self, out_samples: &mut [i16]) -> Result<usize, HalError> {
        let mut read = 0usize;
        for dst in out_samples.iter_mut() {
            let Some((processed, _raw_sec)) = self.capture_ring.pop_frame() else {
                break;
            };
            *dst = processed.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            read += 1;
        }
        Ok(read)
    }

    /// Starts a cellular voice call over the LPASS `VOICE` service and configures routing.
    pub fn start_voice_call(
        &mut self,
        codec: VoiceCodec,
        route: AudioOutputRoute,
    ) -> Result<(), HalError> {
        self.set_output_route(route)?;
        self.voice_path.start(codec, route);
        let mut payload = [0u8; 8];
        payload[0..4].copy_from_slice(&codec.codec_id().to_le_bytes());
        payload[4..8].copy_from_slice(&codec.sample_rate_hz().to_le_bytes());
        self.send_gpr_cmd(GprService::Voice, VOICE_CMD_SET_CODEC, &payload)?;
        self.send_gpr_cmd(GprService::Voice, VOICE_CMD_SET_ECNS, &1u32.to_le_bytes())?;
        self.send_gpr_cmd(GprService::Voice, VOICE_CMD_START_CALL, &[])?;
        Ok(())
    }

    pub fn stop_voice_call(&mut self) -> Result<(), HalError> {
        self.voice_path.stop();
        self.send_gpr_cmd(GprService::Voice, VOICE_CMD_STOP_CALL, &[])?;
        Ok(())
    }

    /// Bridges one cellular voice period: upsamples `modem_rx` into the playback DMA ring and
    /// produces echo-attenuated `out_modem_tx` from 48 kHz `mic_48k`.
    pub fn pump_voice_call(
        &mut self,
        mic_48k: &[i16],
        modem_rx: &[i16],
        out_modem_tx: &mut [i16],
    ) -> Result<(usize, usize), HalError> {
        let rx_frames_48k = self
            .voice_path
            .process_modem_rx(modem_rx, &mut self.playback_ring)?;
        let tx_samples = self
            .voice_path
            .process_mic_tx(mic_48k, modem_rx, out_modem_tx)?;
        Ok((rx_frames_48k, tx_samples))
    }

    /// Handles LPASS LPAIF hardware + ring DMA period-completion interrupts and returns
    /// wakeup flags for the kernel scheduler.
    pub fn handle_dma_irq(&mut self) -> DmaIrqStatus {
        let hw_irq = self.hw.hw_poll_dma_irq();
        let pb_ring = self.playback_ring.acknowledge_period_irq();
        let cap_ring = self.capture_ring.acknowledge_period_irq();
        let voice_done = hw_irq.voice_period_done
            || (self.voice_path.is_active() && (pb_ring || cap_ring));
        let status = DmaIrqStatus {
            playback_period_done: hw_irq.playback_period_done || pb_ring,
            capture_period_done: hw_irq.capture_period_done || cap_ring,
            voice_period_done: voice_done,
            playback_xrun: hw_irq.playback_xrun,
            capture_xrun: hw_irq.capture_xrun,
        };
        if status.any_wakeup() {
            self.wakeup_count = self.wakeup_count.saturating_add(1);
        }
        status
    }
}

/// Convenience constructor targeting the Motorola Edge 70 Fusion (`SM7635`) LPASS audio subsystem.
pub fn new_sm7635_audio_engine(
    lpass_mmio_virt: Option<u64>,
    gpio_mmio_virt: Option<u64>,
) -> AudioEngine<QcomLpassHw> {
    AudioEngine::new(QcomLpassHw::new(lpass_mmio_virt, gpio_mmio_virt))
}
