use drv_qcom_lpass::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};

#[test]
fn gpr_packet_framing_apm_audproc_voice_roundtrip_and_mmio() {
    let mut lpass_mem = vec![0u32; 0x200];
    let mut gpio_mem = vec![0u32; 0x40];
    let lpass_base = lpass_mem.as_mut_ptr() as u64;
    let gpio_base = gpio_mem.as_mut_ptr() as u64;
    let regs = MmioRegion::new(lpass_base);

    // Verify pure GPR wire round-trip across APM, AUDPROC, and VOICE services
    let pkt = GprPacket::new(
        GprService::Voice,
        VOICE_CMD_SET_CODEC,
        42,
        &VoiceCodec::Evs16k.codec_id().to_le_bytes(),
    )
    .expect("build voice GPR packet");
    let mut wire = [0u8; GPR_MAX_PACKET_BYTES];
    let n = pkt.to_wire(&mut wire).expect("encode GPR");
    assert_eq!(n, GPR_HDR_BYTES + 4);
    let decoded = GprPacket::from_wire(&wire[..n]).expect("decode GPR");
    assert_eq!(decoded.hdr.version(), GPR_VERSION_V2);
    assert_eq!(decoded.hdr.header_words(), GPR_HDR_SIZE_WORDS);
    assert_eq!(decoded.hdr.src_domain_id, GPR_DOMAIN_APPS);
    assert_eq!(decoded.hdr.dst_domain_id, GPR_DOMAIN_MODEM);
    assert_eq!(decoded.hdr.dst_port, GPR_SVC_VOICE);
    assert_eq!(decoded.hdr.token, 42);
    assert_eq!(decoded.hdr.opcode, VOICE_CMD_SET_CODEC);
    assert_eq!(
        decoded.payload_bytes(),
        &VoiceCodec::Evs16k.codec_id().to_le_bytes()
    );

    // Initialize engine over mock LPASS MMIO and verify register writes
    let mut engine = new_sm7635_audio_engine(Some(lpass_base), Some(gpio_base));
    assert_eq!(QcomLpassHw::NAME, "qcom-lpass-sm7635");
    assert_eq!(QcomLpassHw::KIND, DriverKind::Bus);
    engine.init().expect("lpass init");
    assert!(engine.hw.is_initialized());
    assert_eq!(regs.read32(LPASS_GPR_TX_CMD_LO), APM_CMD_GRAPH_START);
    assert_eq!(regs.read32(LPASS_GPR_TX_CMD_HI), GPR_SVC_APM);
    assert_eq!(regs.read32(LPASS_GPR_TX_DOORBELL), 1);

    // Switch routing and verify wsa_spkr_en1 / wsa_spkr_en2 bits
    engine
        .set_output_route(AudioOutputRoute::Earpiece)
        .expect("route earpiece");
    assert!(engine.hw.wsa_state().wsa_spkr_en1);
    assert!(!engine.hw.wsa_state().wsa_spkr_en2);
    assert_eq!(
        regs.read32(LPAIF_SWR_WSA_CTL),
        WSA_SPKR_EN1_BIT | WSA_EARPIECE_GAIN_MODE
    );

    engine
        .set_output_route(AudioOutputRoute::StereoSpeakers)
        .expect("route stereo speakers");
    assert!(engine.hw.wsa_state().wsa_spkr_en1);
    assert!(engine.hw.wsa_state().wsa_spkr_en2);
    assert_eq!(
        regs.read32(LPAIF_SWR_WSA_CTL),
        WSA_SPKR_EN1_BIT | WSA_SPKR_EN2_BIT
    );

    engine
        .set_output_route(AudioOutputRoute::UsbC)
        .expect("route usbc");
    assert!(!engine.hw.wsa_state().wsa_spkr_en1);
    assert!(!engine.hw.wsa_state().wsa_spkr_en2);
    assert_eq!(regs.read32(LPAIF_SWR_WSA_CTL), WSA_USBC_BYPASS_MODE);
}

#[test]
fn pcm_playback_and_capture_dma_rings_volume_mute_and_irq_wakeup() {
    let mut lpass_mem = vec![0u32; 0x200];
    let lpass_base = lpass_mem.as_mut_ptr() as u64;
    let regs = MmioRegion::new(lpass_base);
    let mut engine = new_sm7635_audio_engine(Some(lpass_base), None);
    engine.init().expect("init");

    // Play 240 stereo frames (1 exact DMA period) at -6.0 dB (~0.5 amplitude)
    engine.set_volume_db(-60).expect("set -6 dB");
    let mut pcm_in = vec![0i16; DMA_DEFAULT_PERIOD_FRAMES * 2];
    for i in 0..DMA_DEFAULT_PERIOD_FRAMES {
        pcm_in[i * 2] = 16_000;
        pcm_in[i * 2 + 1] = -16_000;
    }
    let queued = engine.play_pcm_frames(&pcm_in).expect("play 16-bit");
    assert_eq!(queued, DMA_DEFAULT_PERIOD_FRAMES);

    let mut drained = vec![0i16; DMA_DEFAULT_PERIOD_FRAMES * 2];
    let n = engine.drain_playback_dma_16(&mut drained);
    assert_eq!(n, DMA_DEFAULT_PERIOD_FRAMES);
    // -6.0 dB halves 16000 -> ~8000
    assert!((drained[0] - 8000).abs() <= 16, "got {}", drained[0]);
    assert!((drained[1] + 8000).abs() <= 16, "got {}", drained[1]);

    // Period completion IRQ must fire and increment wakeup counter
    let irq = engine.handle_dma_irq();
    assert!(irq.playback_period_done);
    assert_eq!(engine.wakeup_count(), 1);

    // Mute silences playback frames
    engine.set_mute(true).expect("mute");
    engine.play_pcm_frames(&[12_000, -12_000]).expect("muted play");
    let mut muted_out = [0i16; 2];
    assert_eq!(engine.drain_playback_dma_16(&mut muted_out), 1);
    assert_eq!(muted_out, [0, 0]);

    // 24-bit stereo playback test at 0 dB
    engine.set_mute(false).expect("unmute");
    engine.set_volume_db(0).expect("0 dB");
    engine.set_sample_format(PcmSampleFormat::Pcm24).expect("24-bit");
    assert_ne!(regs.read32(LPAIF_RDMA_CTL0) & LPAIF_DMA_FORMAT_24BIT, 0);
    let q24 = engine
        .play_pcm24_frames(&[0x0020_0000, -0x0020_0000])
        .expect("play 24-bit");
    assert_eq!(q24, 1);
    let mut out24 = [0i16; 2];
    assert_eq!(engine.drain_playback_dma_16(&mut out24), 1);
    assert_eq!(out24, [8192, -8192]);

    // Hardware LPAIF IRQ status register triggers capture wakeup and clears W1C
    regs.write32(LPAIF_IRQ_STAT0, LPAIF_IRQ_WRDMA_PER_DONE);
    let cap_irq = engine.handle_dma_irq();
    assert!(cap_irq.capture_period_done);
    assert_eq!(regs.read32(LPAIF_IRQ_CLEAR0), LPAIF_IRQ_WRDMA_PER_DONE);
    assert_eq!(engine.wakeup_count(), 2);
}

#[test]
fn dual_mic_nlms_beamformer_suppresses_correlated_ambient_noise() {
    let mut engine = new_sm7635_audio_engine(None, None);
    engine.set_mic_source(MicSource::DualBeamform).expect("dual mic");
    engine.set_mic_gain_db(0).expect("0 dB gain");

    // Synthesize 1024 samples of correlated ambient noise on secondary mic
    // and primary = 0.75 * noise (with zero speech in convergence phase, then speech burst).
    let mut primary = vec![0i16; 1024];
    let mut secondary = vec![0i16; 1024];
    let mut lfsr: u32 = 0xACE1_1234;
    for i in 0..1024 {
        lfsr = lfsr.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let noise = ((lfsr >> 16) as i16) / 4; // +/- 8192 ambient noise
        secondary[i] = noise;
        let speech = if i >= 768 {
            // Clean periodic speech signal in last 256 samples
            if (i / 16) % 2 == 0 { 6000i32 } else { -6000i32 }
        } else {
            0
        };
        primary[i] = (speech + (noise as i32 * 3) / 4).clamp(-32767, 32767) as i16;
    }

    let ingested = engine.ingest_dual_mic_dma(&primary, &secondary);
    assert_eq!(ingested, 1024);

    let mut captured = vec![0i16; 1024];
    let read = engine.capture_pcm_frames(&mut captured).expect("capture");
    assert_eq!(read, 1024);

    // Compare residual noise energy during silence window (samples 512..768)
    let raw_noise_energy: i64 = primary[512..768]
        .iter()
        .map(|&s| (s as i64) * (s as i64))
        .sum();
    let clean_noise_energy: i64 = captured[512..768]
        .iter()
        .map(|&s| (s as i64) * (s as i64))
        .sum();
    assert!(
        clean_noise_energy * 20 < raw_noise_energy,
        "NLMS must attenuate correlated ambient noise by >13 dB: raw={raw_noise_energy}, clean={clean_noise_energy}"
    );

    // Verify speech signal in samples 768..1024 survives with strong correlation
    let mut corr: i64 = 0;
    for i in 768..1024 {
        let expected_speech = if (i / 16) % 2 == 0 { 6000i64 } else { -6000i64 };
        corr += expected_speech * (captured[i] as i64);
    }
    assert!(corr > 0, "speech polarity and energy must be preserved");
}

#[test]
fn cellular_voice_call_bridge_routes_rx_tx_and_attenuates_acoustic_echo() {
    let mut engine = new_sm7635_audio_engine(None, None);
    engine.init().expect("init");
    engine
        .start_voice_call(VoiceCodec::AmrWb16k, AudioOutputRoute::StereoSpeakers)
        .expect("start voice call");
    assert!(engine.voice_path.is_active());
    assert_eq!(engine.hw.hw_last_gpr_opcode(), VOICE_CMD_START_CALL);

    // 16 kHz WB-AMR frame = 320 samples (20 ms) -> 960 frames @ 48 kHz
    let mut modem_rx = [0i16; 320];
    let mut mic_48k = vec![0i16; 960];
    let mut lfsr: u32 = 0x55AA_9876;
    for i in 0..320 {
        lfsr = lfsr.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let far = ((lfsr >> 16) as i16) / 3;
        modem_rx[i] = far;
        // Acoustic speaker->mic echo leaks 50% of far-end signal into 48 kHz mic
        let echo = far / 2;
        mic_48k[i * 3] = echo;
        mic_48k[i * 3 + 1] = echo;
        mic_48k[i * 3 + 2] = echo;
    }

    let mut modem_tx = [0i16; 320];
    let (rx_48k_pushed, tx_16k_out) = engine
        .pump_voice_call(&mic_48k, &modem_rx, &mut modem_tx)
        .expect("pump voice call");
    assert_eq!(rx_48k_pushed, 960);
    assert_eq!(tx_16k_out, 320);

    // Echo energy in second half of frame must be sharply attenuated vs raw mic echo
    let raw_echo_e: i64 = modem_rx[160..320]
        .iter()
        .map(|&s| ((s / 2) as i64) * ((s / 2) as i64))
        .sum();
    let residual_e: i64 = modem_tx[160..320]
        .iter()
        .map(|&s| (s as i64) * (s as i64))
        .sum();
    assert!(
        residual_e * 10 < raw_echo_e,
        "AEC must suppress speakerphone echo by >10 dB: raw={raw_echo_e}, residual={residual_e}"
    );

    // Drain upsampled 48 kHz playback ring and verify voice period wakeup
    let mut spk_out = vec![0i16; 960 * 2];
    assert_eq!(engine.drain_playback_dma_16(&mut spk_out), 960);
    let irq = engine.handle_dma_irq();
    assert!(irq.playback_period_done);
    assert!(irq.voice_period_done);

    engine.stop_voice_call().expect("stop voice call");
    assert!(!engine.voice_path.is_active());
}

#[test]
fn qcom_lpass_bridges_to_universal_audio_chip_descriptor() {
    let detached = QcomLpassHw::new(None, None);
    let desc = detached.into_universal_descriptor();
    assert_eq!(desc.name, "qcom-sm7635-lpass");
    assert_eq!(desc.transport, kernel_driver_kit::audio_crtp::AudioTransport::QcomGpr);
    assert_eq!(desc.mmio_base, SM7635_LPASS_BASE);
    assert_eq!(desc.amp_count, 2);
    assert_eq!(desc.dmic_count, 2);
    assert_eq!(desc.firmware_path, "firmware/audio/qcom/sm7635_adsp.mbn");

    let attached = QcomLpassHw::new(Some(0xDEAD_0000), None);
    assert_eq!(attached.into_universal_descriptor().mmio_base, 0xDEAD_0000);
}
