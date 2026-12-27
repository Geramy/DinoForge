use drv_audio_universal::{
    AMD_STRIX_HALO_ACP_HDA, APPLE_M5_MAX_MCA, AUDIO_REG_AMP_EN, AUDIO_REG_CTRL,
    AUDIO_REG_DMIC_NC_CTL, AUDIO_REG_PB_BYTES, AUDIO_REG_PB_CTL, AUDIO_REG_PB_DOORBELL,
    AUDIO_REG_ROUTE, AUDIO_REG_VOICE_CTL, AUDIO_REG_VOICE_RATE, AUDIO_REG_VOLUME,
    QCOM_SM7635_LPASS, QCOM_SM8750_LPASS, UniversalAudioDevice, UniversalAudioHw, lookup_by_name,
    lookup_by_transport, open_audio_by_name, open_audio_device, registry,
};
use kernel_driver_kit::audio_crtp::{
    AudioRoute, AudioStreamConfig, AudioStreamState, AudioTransport, PcmFormat,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

#[test]
fn registry_contains_all_four_target_platforms() {
    let regs = registry();
    assert_eq!(regs.len(), 4);

    assert_eq!(lookup_by_name("amd-strix-halo-acp-hda"), Some(&AMD_STRIX_HALO_ACP_HDA));
    assert_eq!(lookup_by_name("apple-m5-max-mca"), Some(&APPLE_M5_MAX_MCA));
    assert_eq!(lookup_by_name("qcom-sm8750-lpass"), Some(&QCOM_SM8750_LPASS));
    assert_eq!(lookup_by_name("qcom-sm7635-lpass"), Some(&QCOM_SM7635_LPASS));
    assert_eq!(lookup_by_name("nonexistent-codec"), None);

    assert_eq!(lookup_by_transport(AudioTransport::HdaAcp), Some(&AMD_STRIX_HALO_ACP_HDA));
    assert_eq!(lookup_by_transport(AudioTransport::AppleMca), Some(&APPLE_M5_MAX_MCA));
    assert_eq!(lookup_by_transport(AudioTransport::QcomGpr), Some(&QCOM_SM8750_LPASS));
    assert_eq!(lookup_by_transport(AudioTransport::UsbAudio), None);
}

#[test]
fn descriptor_specs_match_silicon_capabilities() {
    assert_eq!(UniversalAudioHw::NAME, "audio-universal");
    assert_eq!(UniversalAudioHw::KIND, DriverKind::Audio);

    assert_eq!(AMD_STRIX_HALO_ACP_HDA.transport, AudioTransport::HdaAcp);
    assert_eq!(AMD_STRIX_HALO_ACP_HDA.max_sample_rate, 192_000);
    assert_eq!(AMD_STRIX_HALO_ACP_HDA.amp_count, 4);
    assert_eq!(AMD_STRIX_HALO_ACP_HDA.dmic_count, 2);
    assert_eq!(AMD_STRIX_HALO_ACP_HDA.firmware_path, "firmware/audio/amd/acp_strix_halo.bin");

    assert_eq!(APPLE_M5_MAX_MCA.transport, AudioTransport::AppleMca);
    assert_eq!(APPLE_M5_MAX_MCA.max_sample_rate, 96_000);
    assert_eq!(APPLE_M5_MAX_MCA.amp_count, 6);
    assert_eq!(APPLE_M5_MAX_MCA.dmic_count, 3);
    assert_eq!(APPLE_M5_MAX_MCA.firmware_path, "firmware/audio/apple/mca_m5_max.bin");

    assert_eq!(QCOM_SM8750_LPASS.transport, AudioTransport::QcomGpr);
    assert_eq!(QCOM_SM8750_LPASS.amp_count, 2);
    assert_eq!(QCOM_SM8750_LPASS.dmic_count, 3);
    assert_eq!(QCOM_SM8750_LPASS.firmware_path, "firmware/audio/qcom/sm8750_adsp.mbn");

    assert_eq!(QCOM_SM7635_LPASS.transport, AudioTransport::QcomGpr);
    assert_eq!(QCOM_SM7635_LPASS.amp_count, 2);
    assert_eq!(QCOM_SM7635_LPASS.dmic_count, 2);
    assert_eq!(QCOM_SM7635_LPASS.firmware_path, "firmware/audio/qcom/sm7635_adsp.mbn");
}

#[test]
fn amd_strix_halo_192khz_playback_and_mmio_registers() {
    let mut mock_mmio = [0u32; 64];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dev: UniversalAudioDevice = open_audio_device(&AMD_STRIX_HALO_ACP_HDA, Some(base));
    assert!(dev.hw.is_mmio_attached());
    dev.init().unwrap();
    assert!(dev.is_initialized());
    assert_eq!(dev.hw.knobs_applied(), AMD_STRIX_HALO_ACP_HDA.reg_knobs.len());
    assert_eq!(mock_mmio[(AUDIO_REG_CTRL / 4) as usize], 0x0000_0063);
    assert_eq!(mock_mmio[(AUDIO_REG_AMP_EN / 4) as usize], 0x0000_000F);

    let cfg = AudioStreamConfig {
        sample_rate: 192_000,
        channels: 2,
        format: PcmFormat::S32Le,
        period_frames: 480,
    };
    dev.prepare_playback(cfg).unwrap();
    assert_eq!(dev.playback_state(), AudioStreamState::Prepared);

    dev.start_playback().unwrap();
    assert_eq!(dev.playback_state(), AudioStreamState::Running);
    assert_ne!(mock_mmio[(AUDIO_REG_PB_CTL / 4) as usize] & 1, 0);

    let pcm = [0xAAu8; 64]; // 8 frames * 8 bytes/frame (2ch * S32Le)
    let frames = dev.write_pcm(&pcm).unwrap();
    assert_eq!(frames, 8);
    assert_eq!(dev.telemetry().playback_frames, 8);
    assert_eq!(dev.hw.last_playback_bytes(), &pcm);
    assert_eq!(mock_mmio[(AUDIO_REG_PB_BYTES / 4) as usize], 64);
    assert_eq!(mock_mmio[(AUDIO_REG_PB_DOORBELL / 4) as usize], 1);

    dev.pause_playback().unwrap();
    assert_eq!(dev.playback_state(), AudioStreamState::Paused);
    assert_eq!(mock_mmio[(AUDIO_REG_PB_CTL / 4) as usize], 0);

    dev.stop_playback().unwrap();
    assert_eq!(dev.playback_state(), AudioStreamState::Closed);
}

#[test]
fn apple_m5_max_mca_six_amps_routing_volume_and_rate_limit() {
    let mut mock_mmio = [0u32; 64];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dev = open_audio_by_name("apple-m5-max-mca", Some(base)).unwrap();
    dev.init().unwrap();
    assert_eq!(dev.hw.active_amp_mask(), 0x3F); // 6x TAS2764 amps
    assert_eq!(mock_mmio[(AUDIO_REG_AMP_EN / 4) as usize], 0x3F);

    // 192 kHz exceeds Apple M5 Max MCA's 96 kHz max_sample_rate
    let too_fast = AudioStreamConfig {
        sample_rate: 192_000,
        channels: 2,
        format: PcmFormat::S24Le,
        period_frames: 240,
    };
    assert_eq!(dev.prepare_playback(too_fast), Err(HalError::InvalidAlignment));

    // Switch route to Headphones -> speaker amps turn off
    dev.set_route(AudioRoute::Headphones).unwrap();
    assert_eq!(dev.route(), AudioRoute::Headphones);
    assert_eq!(dev.hw.active_amp_mask(), 0);
    assert_eq!(mock_mmio[(AUDIO_REG_AMP_EN / 4) as usize], 0);
    assert_eq!(mock_mmio[(AUDIO_REG_ROUTE / 4) as usize] & 0xFF, 0x03);

    // Volume clamping + mute bit
    assert_eq!(dev.set_volume(150).unwrap(), 100);
    dev.set_mute(true).unwrap();
    assert!(dev.is_muted());
    assert_ne!(mock_mmio[(AUDIO_REG_VOLUME / 4) as usize] & (1 << 31), 0);
}

#[test]
fn qcom_sm8750_and_sm7635_capture_dmic_nc_and_voice_bridge() {
    let mut mock_mmio = [0u32; 64];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut s25 = open_audio_device(&QCOM_SM8750_LPASS, Some(base));
    s25.init().unwrap();
    assert_eq!(s25.hw.active_amp_mask(), 0x03);

    // Capture PCM transfer
    s25.prepare_capture(AudioStreamConfig::STEREO_48K_S16).unwrap();
    s25.start_capture().unwrap();
    let sample_in = [1u8, 2, 3, 4, 5, 6, 7, 8];
    s25.hw.inject_capture_pcm(&sample_in);
    let mut out = [0u8; 8];
    let frames = s25.read_pcm(&mut out).unwrap();
    assert_eq!(frames, 2);
    assert_eq!(out, sample_in);
    assert_eq!(s25.telemetry().capture_frames, 2);

    // Dual-DMIC NC + fixed-point subtraction
    s25.set_dual_mic_nc(true, 24).unwrap();
    assert!(s25.dmic_nc_state().enabled);
    assert_eq!(s25.hw.dmic_attenuation_db(), 24);
    assert_eq!(
        mock_mmio[(AUDIO_REG_DMIC_NC_CTL / 4) as usize],
        (1 << 16) | (24 << 8) | 3
    );
    let mut primary = [1000i16, 2000, -1000];
    let secondary = [400i16, 800, -400];
    s25.apply_dual_mic_subtract_i16(&mut primary, &secondary);
    assert_eq!(primary, [750, 1500, -750]);

    // Cellular voice-call audio bridge
    s25.start_voice_call(16_000, true).unwrap();
    assert!(s25.voice_call_state().active);
    assert_eq!(mock_mmio[(AUDIO_REG_VOICE_RATE / 4) as usize], 16_000);
    assert_ne!(mock_mmio[(AUDIO_REG_VOICE_CTL / 4) as usize] & 1, 0);
    s25.record_voice_frames(320).unwrap();
    assert_eq!(s25.voice_call_state().frames_bridged, 320);
    s25.stop_voice_call().unwrap();
    assert!(!s25.voice_call_state().active);
    assert_eq!(mock_mmio[(AUDIO_REG_VOICE_CTL / 4) as usize], 0);

    // Detached SM7635 LPASS smoke test
    let mut moto = open_audio_device(&QCOM_SM7635_LPASS, None);
    assert!(!moto.hw.is_mmio_attached());
    moto.init().unwrap();
    moto.set_route(AudioRoute::Earpiece).unwrap();
    assert_eq!(moto.hw.active_amp_mask(), 0x01);
    moto.record_dma_irq(false, true);
    assert_eq!(moto.telemetry().irq_count, 1);
    assert_eq!(moto.telemetry().capture_overruns, 1);
}

// ============================================================================
// Real-Silicon Leaf Driver Register & Wire-Protocol Tests
// ============================================================================

#[test]
fn intel_hda_real_bar0_corb_rirb_bdl_and_codec_verbs() {
    use drv_audio_universal::devices::intel_hda::{
        CORB_RUN, GCTL_CRST, HDA_PIN_HP_EN, HDA_PIN_OUT_EN, HDA_REG_CORBCTL, HDA_REG_CORBLBASE,
        HDA_REG_CORBSIZE, HDA_REG_CORBWP, HDA_REG_GCAP, HDA_REG_GCTL, HDA_REG_INTCTL,
        HDA_REG_RINTCNT, HDA_REG_RIRBCTL, HDA_REG_RIRBLBASE, HDA_REG_RIRBSIZE, HDA_REG_STATESTS,
        HDA_VERB_SET_AMP_GAIN_MUTE, HDA_VERB_SET_PIN_WIDGET_CTRL, HDA_VERB_SET_STREAM_FORMAT,
        HdaBdlEntry, IntelHdaHw, RIRB_DMA_EN, SD_BDPL, SD_CBL, SD_CTL, SD_CTL_IOCE, SD_CTL_RUN,
        SD_FMT, SD_LPIB, SD_LVI, encode_hda_stream_fmt, encode_hda_verb, hda_sd_offset,
        open_intel_hda,
    };

    assert_eq!(core::mem::size_of::<HdaBdlEntry>(), 16);
    assert_eq!(IntelHdaHw::NAME, "intel-hda");
    assert_eq!(IntelHdaHw::KIND, DriverKind::Audio);

    // Verify HDA 1.0a stream format encoding
    assert_eq!(encode_hda_stream_fmt(48_000, 2, PcmFormat::S16Le), 0x0011);
    assert_eq!(encode_hda_stream_fmt(44_100, 2, PcmFormat::S16Le), 0x4011);
    assert_eq!(encode_hda_stream_fmt(96_000, 2, PcmFormat::S24Le), 0x0831);
    assert_eq!(encode_hda_stream_fmt(192_000, 2, PcmFormat::S32Le), 0x1841);

    // Verify HDA 1.0a 4-bit and 12-bit verb encodings
    assert_eq!(
        encode_hda_verb(0, 0x02, HDA_VERB_SET_STREAM_FORMAT, 0x0011),
        0x0022_0011
    );
    assert_eq!(
        encode_hda_verb(0, 0x14, HDA_VERB_SET_PIN_WIDGET_CTRL, HDA_PIN_OUT_EN),
        0x0147_0740
    );

    let mut bar0 = vec![0u64; 0x80]; // 1024 bytes, 8-byte aligned
    let base = bar0.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);
    // Pre-populate GCAP (ISS=4 input streams, OSS=4 output streams) & STATESTS (codec 0 present)
    mmio.write16(HDA_REG_GCAP, (4u16 << 12) | (4u16 << 8) | 0x01);
    mmio.write16(HDA_REG_STATESTS, 0x0001);

    let mut dev = open_intel_hda(Some(base), 48);
    assert!(dev.hw.is_mmio_attached());
    dev.init().unwrap();

    // Verify GCTL.CRST, STATESTS, INTCTL, CORB, RIRB real BAR0 registers
    assert_ne!(mmio.read32(HDA_REG_GCTL) & GCTL_CRST, 0);
    assert_eq!(dev.hw.statests(), 0x0001);
    assert_ne!(mmio.read32(HDA_REG_INTCTL) & (1 << 31), 0);
    assert_ne!(mmio.read32(HDA_REG_CORBLBASE), 0);
    assert_eq!(mmio.read8(HDA_REG_CORBSIZE), 0x02);
    assert_ne!(mmio.read8(HDA_REG_CORBCTL) & CORB_RUN, 0);
    assert_ne!(mmio.read32(HDA_REG_RIRBLBASE), 0);
    assert_eq!(mmio.read8(HDA_REG_RIRBSIZE), 0x02);
    assert_eq!(mmio.read16(HDA_REG_RINTCNT), 1);
    assert_ne!(mmio.read8(HDA_REG_RIRBCTL) & RIRB_DMA_EN, 0);

    // Prepare & start 192 kHz S32Le playback on SD4
    let cfg = AudioStreamConfig {
        sample_rate: 192_000,
        channels: 2,
        format: PcmFormat::S32Le,
        period_frames: 240,
    };
    dev.prepare_playback(cfg).unwrap();
    let sd = dev.hw.playback_sd_idx();
    assert_eq!(sd, 4);
    assert_eq!(mmio.read16(hda_sd_offset(sd, SD_FMT)), 0x1841);
    assert_ne!(mmio.read32(hda_sd_offset(sd, SD_BDPL)), 0);
    assert_eq!(mmio.read16(hda_sd_offset(sd, SD_LVI)), 1);
    assert_eq!(
        mmio.read32(hda_sd_offset(sd, SD_CBL)),
        (cfg.period_bytes() * 2) as u32
    );
    assert_eq!(dev.hw.playback_bdl()[0].ioc, 1);

    // Verify SET_STREAM_FORMAT verb pushed into CORB & CORBWP advanced
    let wp = mmio.read16(HDA_REG_CORBWP);
    assert!(wp >= 4);
    assert_eq!(
        dev.hw.corb_entries()[wp as usize],
        encode_hda_verb(0, 0x02, HDA_VERB_SET_STREAM_FORMAT, 0x1841)
    );

    dev.start_playback().unwrap();
    let sd_ctl = mmio.read32(hda_sd_offset(sd, SD_CTL));
    assert_ne!(sd_ctl & SD_CTL_RUN, 0);
    assert_ne!(sd_ctl & SD_CTL_IOCE, 0);

    let pcm = [0x55u8; 64];
    assert_eq!(dev.write_pcm(&pcm).unwrap(), 8);
    assert_eq!(mmio.read32(hda_sd_offset(sd, SD_LPIB)), 64);

    // Switch route to headphones -> SET_PIN_WIDGET_CTRL verb for HP pin 0x21
    dev.set_route(AudioRoute::Headphones).unwrap();
    assert_eq!(
        dev.hw.last_verb(),
        encode_hda_verb(0, 0x21, HDA_VERB_SET_PIN_WIDGET_CTRL, HDA_PIN_OUT_EN | HDA_PIN_HP_EN)
    );

    // Set volume 50% muted -> SET_AMP_GAIN_MUTE verb with mute bit (1<<7)
    dev.set_volume(50).unwrap();
    dev.set_mute(true).unwrap();
    let expected_gain = ((50u32 * 127) / 100) as u16;
    let expected_amp_payload = (1 << 15) | (1 << 13) | (1 << 12) | (1 << 7) | expected_gain;
    assert_eq!(
        dev.hw.last_verb(),
        encode_hda_verb(0, 0x02, HDA_VERB_SET_AMP_GAIN_MUTE, expected_amp_payload)
    );
}

#[test]
fn amd_acp_v6_real_pgfsm_soft_reset_wov_pdm_and_i2stdm_mmio() {
    use drv_audio_universal::devices::amd_acp_v6::{
        ACP_CLKMUX_INTERNAL, ACP_CLKMUX_SEL, ACP_CONTROL, ACP_CONTROL_CLK_EN, ACP_I2STDM_IER,
        ACP_I2STDM_IRER, ACP_I2STDM_ITER, ACP_I2STDM_TXFRMT, ACP_PGFSM_CONTROL, ACP_PGFSM_POWER_ON,
        ACP_SOFT_RESET, ACP_WOV_CLK_CTRL, ACP_WOV_PDM_DMA_ENABLE, ACP_WOV_PDM_ENABLE,
        ACP_WOV_RX_INTR_WATERMARK_SIZE, ACP_WOV_RX_RINGBUFADDR, ACP_WOV_RX_RINGBUFSIZE,
        AmdAcpV6Hw, open_amd_acp_v6,
    };

    assert_eq!(AmdAcpV6Hw::NAME, "amd-acp-v6");
    assert_eq!(AmdAcpV6Hw::KIND, DriverKind::Audio);

    let mut bar0 = vec![0u64; 0x600]; // 12 KiB covering 0x0000..0x3000
    let base = bar0.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);

    let mut dev = open_amd_acp_v6(Some(base), 50);
    dev.init().unwrap();
    assert!(dev.hw.is_pgfsm_powered());
    assert!(dev.hw.soft_reset_completed());

    // Verify PGFSM -> soft reset deassert -> clock enable -> clkmux -> WOV PDM ring -> I2STDM
    assert_eq!(mmio.read32(ACP_PGFSM_CONTROL), ACP_PGFSM_POWER_ON);
    assert_eq!(mmio.read32(ACP_SOFT_RESET), 0);
    assert_eq!(mmio.read32(ACP_CONTROL), ACP_CONTROL_CLK_EN);
    assert_eq!(mmio.read32(ACP_CLKMUX_SEL), ACP_CLKMUX_INTERNAL);
    assert_eq!(mmio.read32(ACP_I2STDM_IER), 1);
    assert_ne!(mmio.read32(ACP_WOV_RX_RINGBUFADDR), 0);
    assert_eq!(mmio.read32(ACP_WOV_RX_RINGBUFSIZE), 4096);
    assert_ne!(mmio.read32(ACP_WOV_RX_INTR_WATERMARK_SIZE), 0);
    assert_ne!(mmio.read32(ACP_WOV_CLK_CTRL), 0);

    // I2STDM playback bringup
    dev.prepare_playback(AudioStreamConfig::STEREO_48K_S16).unwrap();
    assert_ne!(mmio.read32(ACP_I2STDM_TXFRMT) & 1, 0);
    dev.start_playback().unwrap();
    assert_ne!(mmio.read32(ACP_I2STDM_ITER) & 1, 0);

    // WOV PDM DMIC capture bringup
    dev.prepare_capture(AudioStreamConfig::STEREO_48K_S16).unwrap();
    assert_ne!(mmio.read32(ACP_I2STDM_IRER) & 1, 0);
    dev.start_capture().unwrap();
    assert_eq!(mmio.read32(ACP_WOV_PDM_ENABLE), 1);
    assert_eq!(mmio.read32(ACP_WOV_PDM_DMA_ENABLE), 1);

    // Companion HDA codec routing verbs recorded on route/volume changes
    dev.set_route(AudioRoute::Headphones).unwrap();
    assert_eq!(dev.hw.companion_hda_route(), AudioRoute::Headphones);
    assert!(!dev.hw.companion_hda_verbs().is_empty());

    dev.stop_capture().unwrap();
    assert_eq!(mmio.read32(ACP_WOV_PDM_ENABLE), 0);
    assert_eq!(mmio.read32(ACP_WOV_PDM_DMA_ENABLE), 0);
}

#[test]
fn apple_mca_real_syncgen_txa_admac_and_six_tas2764_smart_amps() {
    use drv_audio_universal::devices::apple_mca::{
        ADMAC_CTL_EN, ADMAC_RX_CTL, ADMAC_TX_CTL, AppleMcaHw, MCA_RXA_CONF, MCA_SYNCGEN_EN,
        MCA_SYNCGEN_HI_NCO, MCA_SYNCGEN_MCLK_SEL, MCA_SYNCGEN_STATUS, MCA_TXA_CHANMASK,
        MCA_TXA_CONF, MCA_TXA_EN, MCA_TXA_STATUS, TAS2764_M5_MAX_I2C_ADDRS, TAS2764_MODE_ACTIVE,
        TAS2764_MODE_SHUTDOWN, TAS2764_REG_DVC_PCM, TAS2764_REG_MODE_CTRL, open_apple_mca,
    };

    assert_eq!(AppleMcaHw::NAME, "apple-mca");
    assert_eq!(AppleMcaHw::KIND, DriverKind::Audio);

    let mut mmio_buf = vec![0u64; 0x1040]; // 33 KiB covering 0x0000..0x8200
    let base = mmio_buf.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);

    let mut dev = open_apple_mca(Some(base), 112);
    dev.init().unwrap();

    // Verify SYNCGEN + 6-channel speaker mask + TAS2764 active mode
    assert_eq!(mmio.read32(MCA_SYNCGEN_STATUS), MCA_SYNCGEN_EN);
    assert_eq!(mmio.read32(MCA_SYNCGEN_MCLK_SEL), 1);
    assert_ne!(mmio.read32(MCA_SYNCGEN_HI_NCO), 0);
    assert_eq!(mmio.read32(MCA_TXA_CHANMASK), 0x3F);
    assert_eq!(dev.hw.tas2764_mode(), TAS2764_MODE_ACTIVE);

    // Prepare & start 96 kHz playback + 48 kHz capture
    let cfg_96k = AudioStreamConfig {
        sample_rate: 96_000,
        channels: 6,
        format: PcmFormat::S24Le,
        period_frames: 240,
    };
    dev.prepare_playback(cfg_96k).unwrap();
    assert_eq!(mmio.read32(MCA_SYNCGEN_HI_NCO), 0x0185_1EB8);
    assert_ne!(mmio.read32(MCA_TXA_CONF), 0);
    dev.start_playback().unwrap();
    assert_eq!(mmio.read32(MCA_TXA_STATUS), MCA_TXA_EN);
    assert_ne!(mmio.read32(ADMAC_TX_CTL) & ADMAC_CTL_EN, 0);

    dev.prepare_capture(AudioStreamConfig::STEREO_48K_S16).unwrap();
    assert_ne!(mmio.read32(MCA_RXA_CONF), 0);
    dev.start_capture().unwrap();
    assert_ne!(mmio.read32(ADMAC_RX_CTL) & ADMAC_CTL_EN, 0);

    // Volume update writes TAS2764_REG_DVC_PCM across all 6 smart amps (0x38..=0x3D)
    dev.set_volume(100).unwrap();
    assert_eq!(dev.hw.tas2764_dvc(), 0x00);
    let dvc_writes: Vec<u8> = dev
        .hw
        .i2c_log()
        .iter()
        .filter(|w| w.reg == TAS2764_REG_DVC_PCM && w.val == 0x00)
        .map(|w| w.i2c_addr)
        .collect();
    assert_eq!(dvc_writes.as_slice(), &TAS2764_M5_MAX_I2C_ADDRS);

    // Switching to Headphones shuts down all 6 TAS2764 speaker amps
    dev.set_route(AudioRoute::Headphones).unwrap();
    assert_eq!(dev.hw.tas2764_mode(), TAS2764_MODE_SHUTDOWN);
    assert_eq!(mmio.read32(MCA_TXA_CHANMASK), 0x03);
    assert!(
        dev.hw
            .i2c_log()
            .iter()
            .any(|w| w.reg == TAS2764_REG_MODE_CTRL && w.val == TAS2764_MODE_SHUTDOWN)
    );
}

#[test]
fn qcom_lpass_real_gpr_v2_ipcc_and_lpaif_dma_mmio() {
    use drv_audio_universal::devices::qcom_lpass::{
        APM_CMD_GRAPH_OPEN, AUDPROC_CMD_SET_VOLUME, GPR_VERSION_V2, GprPktHeader,
        IPCC_CLIENT_LPASS, IPCC_REG_SEND_DATA, IPCC_SIGNAL_GLINK, LPAIF_DMA_ENABLE,
        LPAIF_RDMA_BASE, LPAIF_RDMA_BUFF_LEN, LPAIF_RDMA_CTL, LPAIF_RDMA_PER_LEN,
        LPAIF_WRDMA_CTL, QcomLpassAudioHw, QcomLpassVariant, STREAM_CMD_START, encode_ipcc_send,
        open_qcom_lpass,
    };

    assert_eq!(core::mem::size_of::<GprPktHeader>(), 24);
    assert_eq!(QcomLpassAudioHw::NAME, "qcom-lpass");
    assert_eq!(QcomLpassAudioHw::KIND, DriverKind::Audio);

    let mut mmio_buf = vec![0u64; 0x400]; // 8 KiB covering 0x0000..0x2000
    let base = mmio_buf.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);

    let mut s25 = open_qcom_lpass(QcomLpassVariant::Sm8750, Some(base), 192);
    s25.init().unwrap();

    // Verify IPCC doorbell + GPR v2 APM_CMD_GRAPH_OPEN & AUDPROC_CMD_SET_VOLUME
    assert_eq!(
        mmio.read32(IPCC_REG_SEND_DATA),
        encode_ipcc_send(IPCC_CLIENT_LPASS, IPCC_SIGNAL_GLINK)
    );
    let gpr_log = s25.hw.gpr_tx_log();
    assert_eq!(gpr_log[0].version(), GPR_VERSION_V2);
    assert_eq!(gpr_log[0].header_size_bytes(), 24);
    assert_eq!(gpr_log[0].opcode, APM_CMD_GRAPH_OPEN);
    assert!(gpr_log.iter().any(|p| p.opcode == AUDPROC_CMD_SET_VOLUME));

    // Playback stream programs LPAIF RDMA registers & sends STREAM_CMD_START
    s25.prepare_playback(AudioStreamConfig::STEREO_48K_S16).unwrap();
    assert_ne!(mmio.read32(LPAIF_RDMA_BASE), 0);
    assert_eq!(mmio.read32(LPAIF_RDMA_BUFF_LEN), (4096 / 4) - 1);
    assert_eq!(
        mmio.read32(LPAIF_RDMA_PER_LEN),
        (AudioStreamConfig::STEREO_48K_S16.period_bytes() / 4) as u32 - 1
    );
    s25.start_playback().unwrap();
    assert_ne!(mmio.read32(LPAIF_RDMA_CTL) & LPAIF_DMA_ENABLE, 0);
    assert!(s25.hw.gpr_tx_log().iter().any(|p| p.opcode == STREAM_CMD_START));

    // Capture stream programs LPAIF WRDMA enable
    s25.prepare_capture(AudioStreamConfig::STEREO_48K_S16).unwrap();
    s25.start_capture().unwrap();
    assert_ne!(mmio.read32(LPAIF_WRDMA_CTL) & LPAIF_DMA_ENABLE, 0);

    // Detached SM7635 LPASS check
    let mut moto = open_qcom_lpass(QcomLpassVariant::Sm7635, None, 194);
    assert_eq!(moto.descriptor().max_sample_rate, 96_000);
    assert_eq!(moto.descriptor().dmic_count, 2);
    moto.init().unwrap();
    assert!(moto.hw.ipcc_doorbells() >= 3);
}

#[test]
fn tegra_alc5639_real_i2s1_adma_and_switch_audio_routing_mmio() {
    use drv_audio_universal::devices::tegra_alc5639::{
        ALC5639_I2C_ADDR, ALC5639_PWR_DIG1_ACTIVE, ALC5639_REG_HP_VOL, ALC5639_REG_PWR_DIG1,
        ALC5639_REG_RESET, ALC5639_REG_SPK_VOL, ALC5639_REG_STEREO_DAC_MIXER,
        ALC5639_VOL_MUTE_LR, TEGRA_ADMA_CH_CMD, TEGRA_ADMA_CH_CMD_XFER_EN, TEGRA_ADMA_CH_CTRL,
        TEGRA_ADMA_CH_TC, TEGRA_I2S_CTRL, TEGRA_I2S_CTRL_MASTER_EN, TEGRA_I2S_ENABLE,
        TEGRA_I2S_RX_ENABLE, TEGRA_I2S_SOFT_RESET, TEGRA_I2S_TIMING, TEGRA_I2S_TX_ENABLE,
        TegraAlc5639Hw, open_tegra_alc5639,
    };

    assert_eq!(TegraAlc5639Hw::NAME, "tegra-alc5639");
    assert_eq!(TegraAlc5639Hw::KIND, DriverKind::Audio);

    let mut i2s_mmio = vec![0u32; 0x100 / 4];
    let mut adma_mmio = vec![0u32; 0x100 / 4];
    let i2s_base = i2s_mmio.as_mut_ptr() as u64;
    let adma_base = adma_mmio.as_mut_ptr() as u64;

    let mut dev = open_tegra_alc5639(Some(i2s_base), 77);
    dev.hw.attach_adma_mmio(adma_base);
    assert!(dev.hw.is_mmio_attached());
    assert!(dev.hw.is_adma_attached());

    dev.init().unwrap();

    // Verify Tegra210 AHUB I2S1 init MMIO writes
    assert_eq!(i2s_mmio[(TEGRA_I2S_SOFT_RESET / 4) as usize], 0);
    assert_eq!(i2s_mmio[(TEGRA_I2S_ENABLE / 4) as usize], 1);
    assert_ne!(
        i2s_mmio[(TEGRA_I2S_CTRL / 4) as usize] & TEGRA_I2S_CTRL_MASTER_EN,
        0
    );
    assert_ne!(i2s_mmio[(TEGRA_I2S_TIMING / 4) as usize], 0);

    // Verify Realtek ALC5639 (0x1C) reset, digital power, DAC mixer, and speaker unmute
    assert_eq!(dev.hw.pwr_dig1_reg(), ALC5639_PWR_DIG1_ACTIVE);
    assert_eq!(dev.hw.spk_vol_reg() & ALC5639_VOL_MUTE_LR, 0);
    assert_ne!(dev.hw.hp_vol_reg() & ALC5639_VOL_MUTE_LR, 0);
    let log = dev.hw.i2c_log();
    assert!(log.iter().all(|w| w.i2c_addr == ALC5639_I2C_ADDR));
    assert!(log.iter().any(|w| w.reg == ALC5639_REG_RESET));
    assert!(log.iter().any(|w| w.reg == ALC5639_REG_PWR_DIG1 && w.val == ALC5639_PWR_DIG1_ACTIVE));
    assert!(log.iter().any(|w| w.reg == ALC5639_REG_STEREO_DAC_MIXER));

    // Playback & capture stream programming on I2S1 + ADMA
    dev.prepare_playback(AudioStreamConfig::STEREO_48K_S16).unwrap();
    assert_ne!(adma_mmio[(TEGRA_ADMA_CH_CTRL / 4) as usize], 0);
    assert_eq!(
        adma_mmio[(TEGRA_ADMA_CH_TC / 4) as usize],
        AudioStreamConfig::STEREO_48K_S16.period_bytes() as u32
    );
    dev.start_playback().unwrap();
    assert_eq!(i2s_mmio[(TEGRA_I2S_TX_ENABLE / 4) as usize], 1);
    assert_eq!(
        adma_mmio[(TEGRA_ADMA_CH_CMD / 4) as usize],
        TEGRA_ADMA_CH_CMD_XFER_EN
    );

    let pcm = [0x22u8; 32];
    assert_eq!(dev.write_pcm(&pcm).unwrap(), 8);
    assert_eq!(dev.hw.last_playback_bytes(), &pcm);

    dev.prepare_capture(AudioStreamConfig::STEREO_48K_S16).unwrap();
    dev.start_capture().unwrap();
    assert_eq!(i2s_mmio[(TEGRA_I2S_RX_ENABLE / 4) as usize], 1);
    dev.hw.inject_capture_pcm(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut cap = [0u8; 8];
    assert_eq!(dev.read_pcm(&mut cap).unwrap(), 2);
    assert_eq!(cap, [1, 2, 3, 4, 5, 6, 7, 8]);

    // Route switch -> 3.5mm Headphone jack unmutes HP_VOL and mutes SPK_VOL
    dev.set_route(AudioRoute::Headphones).unwrap();
    assert!(!dev.hw.is_hdmi_audio_active());
    assert_ne!(dev.hw.spk_vol_reg() & ALC5639_VOL_MUTE_LR, 0);
    assert_eq!(dev.hw.hp_vol_reg() & ALC5639_VOL_MUTE_LR, 0);
    assert!(dev.hw.i2c_log().iter().any(|w| w.reg == ALC5639_REG_HP_VOL));
    assert!(dev.hw.i2c_log().iter().any(|w| w.reg == ALC5639_REG_SPK_VOL));

    // Route switch -> Docked HDMI mutes both analog speakers & 3.5mm jack
    dev.set_route(AudioRoute::HdmiDp).unwrap();
    assert!(dev.hw.is_hdmi_audio_active());
    assert_ne!(dev.hw.spk_vol_reg() & ALC5639_VOL_MUTE_LR, 0);
    assert_ne!(dev.hw.hp_vol_reg() & ALC5639_VOL_MUTE_LR, 0);

    // Stopping streams clears TX/RX enable and ADMA command
    dev.stop_playback().unwrap();
    dev.stop_capture().unwrap();
    assert_eq!(i2s_mmio[(TEGRA_I2S_TX_ENABLE / 4) as usize], 0);
    assert_eq!(i2s_mmio[(TEGRA_I2S_RX_ENABLE / 4) as usize], 0);
    assert_eq!(adma_mmio[(TEGRA_ADMA_CH_CMD / 4) as usize], 0);
}
