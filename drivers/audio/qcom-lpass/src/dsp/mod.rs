//! LPASS PCM DMA rings, fixed-point NLMS dual-mic noise canceller, cellular
//! voice call bridge (`VoiceCallAudioPath`), gain math, and CRTP `AudioEngine<H>`.


mod ring;
mod voice;
pub use ring::*;
pub use voice::*;

use crate::gpr::{
    APM_CMD_GRAPH_OPEN, APM_CMD_GRAPH_START, AUDPROC_CMD_SET_MIC_GAIN, AUDPROC_CMD_SET_MUTE,
    AUDPROC_CMD_SET_NS_MODE, AUDPROC_CMD_SET_ROUTE, AUDPROC_CMD_SET_VOLUME, AudioHw,
    AudioOutputRoute, DmaIrqStatus, GprPacket, GprService, MicSource, PcmSampleFormat,
    QcomLpassHw, VOICE_CMD_SET_CODEC, VOICE_CMD_SET_ECNS, VOICE_CMD_START_CALL,
    VOICE_CMD_STOP_CALL, WsaAmpState,
};
use kernel_hal::HalError;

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
