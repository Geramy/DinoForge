use kernel_driver_kit::audio_crtp::{
    AudioChipDescriptor, AudioEngine, AudioHw, AudioRoute, AudioStreamConfig, AudioStreamDirection,
    AudioStreamState, AudioTransport, PcmFormat,
};
use kernel_driver_kit::camera_crtp::{
    CameraAwbGains, CameraControls, CameraEngine, CameraFacing, CameraHw, CameraSensorDescriptor,
    CameraSessionState, CameraSubsystemDescriptor, CameraTransport, apply_awb_srgb_pixel,
};
use kernel_driver_kit::display_crtp::{
    DISPLAY_BRIGHTNESS_MAX, DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode,
    DisplayTransport, DpmsState, PixelFormat, brightness_level_to_nits,
};
use kernel_driver_kit::hid_crtp::{
    HidChipDescriptor, HidEngine, HidHw, HidKeyEvent, HidKind, HidRotation, HidTransport, MOD_CTRL,
    MOD_SHIFT, StylusSample, TouchContact,
};
use kernel_driver_kit::power_crtp::{
    BACKLIGHT_MAX, BatteryTelemetry, HapticEffect, JeitaZone, PowerChipDescriptor, PowerEngine,
    PowerHw, PowerTransport, SystemPowerMode, ThermalZone, compute_jeita_policy,
    evaluate_fan_curve,
};
use kernel_driver_kit::rtkit_crtp::{
    A2I_CONTROL, A2I_SEND0, A2I_SEND1, CTRL_EMPTY, CTRL_FULL, EP_CRASHLOG, EP_IOREPORT, EP_MGMT,
    EP_SYSLOG, HELLO, I2A_CONTROL, I2A_RECV0, I2A_RECV1, IOP_PWR_STATE, RTKIT_MAX_VERSION,
    RTKIT_MIN_VERSION, RTKIT_PWR_STATE_ON, RTKIT_PWR_STATE_SLEEP, RtkitEndpointDesc, RtkitEngine,
    RtkitHw, RtkitMailbox, RtkitMsg, RtkitState,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

// ============================================================================
// 1. RTKit v12 Mailbox CRTP Tests
// ============================================================================

const EP_AGX_WORK: u8 = 0x20;
const EP_SEP_KEYSTORE: u8 = 0x21;

const MOCK_RTKIT_ENDPOINTS: &[RtkitEndpointDesc] = &[
    RtkitEndpointDesc {
        id: EP_AGX_WORK,
        name: "agx-work",
        auto_start: true,
        needs_buffer: false,
    },
    RtkitEndpointDesc {
        id: EP_SEP_KEYSTORE,
        name: "sep-keystore",
        auto_start: false,
        needs_buffer: false,
    },
];

struct MockRtkitHw {
    mailbox: RtkitMailbox,
    next_buf_phys: u64,
    app_msgs_received: usize,
    last_app_msg: Option<RtkitMsg>,
}

impl MockRtkitHw {
    fn detached(auto_reply: bool) -> Self {
        let mut mailbox = RtkitMailbox::new_detached();
        mailbox.set_auto_reply(auto_reply);
        Self {
            mailbox,
            next_buf_phys: 0x8000_0000,
            app_msgs_received: 0,
            last_app_msg: None,
        }
    }
}

impl DriverMeta for MockRtkitHw {
    const NAME: &'static str = "mock-apple-asc";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl RtkitHw for MockRtkitHw {
    fn hw_mailbox(&mut self) -> &mut RtkitMailbox {
        &mut self.mailbox
    }

    fn hw_mailbox_ref(&self) -> &RtkitMailbox {
        &self.mailbox
    }

    fn hw_endpoints(&self) -> &'static [RtkitEndpointDesc] {
        MOCK_RTKIT_ENDPOINTS
    }

    fn hw_alloc_buffer(&mut self, _endpoint: u8, size_pages: u8) -> Result<PhysAddr, HalError> {
        let phys = PhysAddr::new(self.next_buf_phys);
        self.next_buf_phys += (size_pages.max(1) as u64) * 4096;
        Ok(phys)
    }

    fn hw_on_app_msg(&mut self, msg: RtkitMsg) {
        self.app_msgs_received += 1;
        self.last_app_msg = Some(msg);
    }

    fn hw_poll_limit(&self) -> u32 {
        64
    }
}

#[test]
fn rtkit_detached_auto_handshake_and_power_transitions() {
    let mut engine = RtkitEngine::new(MockRtkitHw::detached(true));
    assert_eq!(engine.state(), RtkitState::Reset);

    let ver = engine.boot_handshake().expect("detached RTKit handshake");
    assert_eq!(ver, RTKIT_MAX_VERSION);
    assert_eq!(engine.state(), RtkitState::Running);
    assert_eq!(engine.iop_power_state(), RTKIT_PWR_STATE_ON);
    assert!(engine.is_endpoint_started(EP_MGMT));
    assert!(engine.is_endpoint_started(EP_CRASHLOG));
    assert!(engine.is_endpoint_started(EP_SYSLOG));
    assert!(engine.is_endpoint_started(EP_AGX_WORK));
    assert!(!engine.is_endpoint_started(EP_SEP_KEYSTORE));

    // Manual endpoint start & app send
    engine
        .start_endpoint(EP_SEP_KEYSTORE)
        .expect("start optional ep");
    assert!(engine.is_endpoint_started(EP_SEP_KEYSTORE));
    engine
        .send_app_msg(EP_AGX_WORK, 0xDEAD_BEEF_CAFE_0001)
        .expect("send app msg");

    // Sleep -> rejects app messages -> Wake
    engine.sleep().expect("sleep IOP");
    assert_eq!(engine.state(), RtkitState::Sleeping);
    assert_eq!(engine.iop_power_state(), RTKIT_PWR_STATE_SLEEP);
    assert_eq!(
        engine.send_app_msg(EP_AGX_WORK, 1),
        Err(HalError::Unsupported)
    );
    engine.wake().expect("wake IOP");
    assert_eq!(engine.state(), RtkitState::Running);
    assert_eq!(engine.iop_power_state(), RTKIT_PWR_STATE_ON);
}

#[test]
fn rtkit_scripted_handshake_buffer_provisioning_and_crashlog() {
    let mut hw = MockRtkitHw::detached(false);
    // Script full ASC -> AP responses:
    // 1. HELLO_ACK(11, 12)
    hw.mailbox
        .inject_rx(RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION))
        .unwrap();
    // 2. EPMAP chunk 0 (system eps) + chunk 1 (app eps, last = true)
    let chunk0 = (1u32 << EP_CRASHLOG) | (1u32 << EP_SYSLOG) | (1u32 << EP_IOREPORT);
    let chunk1 = 1u32 << (EP_AGX_WORK - 32);
    hw.mailbox
        .inject_rx(RtkitMsg::epmap(0, chunk0, false))
        .unwrap();
    hw.mailbox
        .inject_rx(RtkitMsg::epmap(1, chunk1, true))
        .unwrap();
    // 3. Interleaved BUFFER_REQUESTs for crashlog & syslog before IOP_PWR_STATE_ACK
    hw.mailbox
        .inject_rx(RtkitMsg::buffer_request(EP_CRASHLOG, 2, 0))
        .unwrap();
    hw.mailbox
        .inject_rx(RtkitMsg::buffer_request(EP_SYSLOG, 4, 0))
        .unwrap();
    hw.mailbox
        .inject_rx(RtkitMsg::iop_pwr_state_ack(RTKIT_PWR_STATE_ON))
        .unwrap();

    let mut engine = RtkitEngine::new(hw);
    let ver = engine.boot_handshake().expect("scripted RTKit handshake");
    assert_eq!(ver, 12);
    assert_eq!(engine.state(), RtkitState::Running);
    assert_eq!(engine.buffers_provisioned(), 2);
    assert_eq!(engine.crashlog_phys(), PhysAddr::new(0x8000_0000));
    assert_eq!(engine.syslog_phys(), PhysAddr::new(0x8000_2000));
    assert!(engine.hw.mailbox.tx_count() >= 7);
    assert_eq!(engine.hw.mailbox.tx_history()[0].msg_type(), HELLO);

    // Application message dispatch via poll_once
    engine
        .hw
        .mailbox
        .inject_rx(RtkitMsg::new(EP_AGX_WORK, 0x1234_5678))
        .unwrap();
    let msg = engine.poll_once().unwrap().unwrap();
    assert_eq!(msg.endpoint(), EP_AGX_WORK);
    assert_eq!(engine.hw.app_msgs_received, 1);
    assert_eq!(engine.hw.last_app_msg.unwrap().msg0, 0x1234_5678);

    // Crashlog notification transitions state to Crashed
    engine
        .hw
        .mailbox
        .inject_rx(RtkitMsg::new(EP_CRASHLOG, 0xBAD0_0001))
        .unwrap();
    let _ = engine.poll_once().unwrap();
    assert_eq!(engine.state(), RtkitState::Crashed);
}

#[test]
fn rtkit_live_mmio_register_io() {
    #[repr(C, align(64))]
    struct MockMmioPage([u8; 0x1000]);
    let mut page = MockMmioPage([0u8; 0x1000]);
    let base = page.0.as_mut_ptr() as u64;

    // Preload I2A_CONTROL = ready (not empty) and I2A_RECV0/RECV1 with IOP_PWR_STATE_ACK
    let ack = RtkitMsg::iop_pwr_state_ack(RTKIT_PWR_STATE_ON);
    unsafe {
        core::ptr::write_volatile((base + A2I_CONTROL) as *mut u32, 0);
        core::ptr::write_volatile((base + I2A_CONTROL) as *mut u32, 0);
        core::ptr::write_volatile((base + I2A_RECV0) as *mut u32, ack.msg0 as u32);
        core::ptr::write_volatile((base + I2A_RECV0 + 4) as *mut u32, (ack.msg0 >> 32) as u32);
        core::ptr::write_volatile((base + I2A_RECV1) as *mut u32, ack.msg1);
    }

    let mut mbox = RtkitMailbox::new_mmio(base);
    mbox.set_emulate_doorbell(true);
    assert!(mbox.is_live_mmio());

    let tx = RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON);
    mbox.send(tx, 10).expect("MMIO send");
    unsafe {
        let ctrl = core::ptr::read_volatile((base + A2I_CONTROL) as *const u32);
        assert_eq!(ctrl & CTRL_FULL, CTRL_FULL);
        let lo = core::ptr::read_volatile((base + A2I_SEND0) as *const u32) as u64;
        let hi = core::ptr::read_volatile((base + A2I_SEND0 + 4) as *const u32) as u64;
        let m1 = core::ptr::read_volatile((base + A2I_SEND1) as *const u32);
        assert_eq!((hi << 32) | lo, tx.msg0);
        assert_eq!(m1, tx.msg1);
        assert_eq!((((hi << 32) | lo) >> 52) as u8, IOP_PWR_STATE);
    }

    let rx = mbox.try_recv().expect("MMIO recv");
    assert_eq!(rx, ack);
    unsafe {
        let ctrl = core::ptr::read_volatile((base + I2A_CONTROL) as *const u32);
        assert_eq!(ctrl & CTRL_EMPTY, CTRL_EMPTY);
    }
    assert!(mbox.try_recv().is_none());
}

// ============================================================================
// 2. Audio Engine CRTP Tests
// ============================================================================

struct MockAudioHw {
    dmic_count: u8,
    route: AudioRoute,
    volume: u8,
    muted: bool,
    playback_running: bool,
    capture_running: bool,
    voice_active: bool,
    dmic_nc_enabled: bool,
    submitted_bytes: usize,
}

impl MockAudioHw {
    fn new(dmic_count: u8) -> Self {
        Self {
            dmic_count,
            route: AudioRoute::Speakers,
            volume: 0,
            muted: false,
            playback_running: false,
            capture_running: false,
            voice_active: false,
            dmic_nc_enabled: false,
            submitted_bytes: 0,
        }
    }
}

impl DriverMeta for MockAudioHw {
    const NAME: &'static str = "mock-qcom-lpass";
    const KIND: DriverKind = DriverKind::Audio;
}

impl AudioHw for MockAudioHw {
    fn hw_descriptor(&self) -> AudioChipDescriptor {
        AudioChipDescriptor {
            name: "SM8750-LPASS",
            vendor: "Qualcomm",
            transport: AudioTransport::QcomGpr,
            mmio_base: 0x0680_0000,
            irq: 142,
            max_sample_rate: 192_000,
            amp_count: 2,
            dmic_count: self.dmic_count,
            firmware_path: "/lib/firmware/qcom/sm8750/adsp.mbn",
            reg_knobs: &[(0x0010, 0x1), (0x0014, 0x3)],
        }
    }

    fn hw_configure_stream(
        &mut self,
        _dir: AudioStreamDirection,
        _cfg: AudioStreamConfig,
    ) -> Result<(), HalError> {
        Ok(())
    }

    fn hw_set_stream_running(
        &mut self,
        dir: AudioStreamDirection,
        running: bool,
    ) -> Result<(), HalError> {
        match dir {
            AudioStreamDirection::Playback => self.playback_running = running,
            AudioStreamDirection::Capture => self.capture_running = running,
        }
        Ok(())
    }

    fn hw_set_route(&mut self, route: AudioRoute) -> Result<(), HalError> {
        self.route = route;
        Ok(())
    }

    fn hw_set_volume(&mut self, volume_pct: u8, muted: bool) -> Result<(), HalError> {
        self.volume = volume_pct;
        self.muted = muted;
        Ok(())
    }

    fn hw_submit_playback(&mut self, pcm_bytes: &[u8]) -> Result<usize, HalError> {
        self.submitted_bytes += pcm_bytes.len();
        Ok(pcm_bytes.len())
    }

    fn hw_read_capture(&mut self, out_bytes: &mut [u8]) -> Result<usize, HalError> {
        for (i, b) in out_bytes.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        Ok(out_bytes.len())
    }

    fn hw_set_dmic_nc(&mut self, enabled: bool, _attenuation_db: u8) -> Result<(), HalError> {
        self.dmic_nc_enabled = enabled;
        Ok(())
    }

    fn hw_set_voice_bridge(&mut self, active: bool, _modem_rate_hz: u32) -> Result<(), HalError> {
        self.voice_active = active;
        Ok(())
    }
}

#[test]
fn audio_engine_streams_routing_dmic_nc_and_voice_call() {
    let mut engine = AudioEngine::new(MockAudioHw::new(2));
    engine.init().expect("audio init");
    assert!(engine.is_initialized());
    assert_eq!(engine.descriptor().transport, AudioTransport::QcomGpr);

    // Route & volume clamping
    engine.set_route(AudioRoute::Headphones).unwrap();
    assert_eq!(engine.route(), AudioRoute::Headphones);
    assert_eq!(engine.set_volume(130).unwrap(), 100);
    assert_eq!(engine.hw.volume, 100);
    engine.set_mute(true).unwrap();
    assert!(engine.is_muted());
    engine.set_mute(false).unwrap();

    // Reject sample rate above chip max
    let bad_cfg = AudioStreamConfig {
        sample_rate: 384_000,
        channels: 2,
        format: PcmFormat::S32Le,
        period_frames: 480,
    };
    assert_eq!(engine.prepare_playback(bad_cfg), Err(HalError::InvalidAlignment));

    // Playback lifecycle + PCM write
    let cfg = AudioStreamConfig::STEREO_48K_S16;
    assert_eq!(cfg.frame_bytes(), 4);
    assert_eq!(cfg.period_bytes(), 1920);
    assert_eq!(cfg.period_duration_us(), 10_000);

    engine.prepare_playback(cfg).unwrap();
    assert_eq!(engine.playback_state(), AudioStreamState::Prepared);
    engine.start_playback().unwrap();
    assert_eq!(engine.playback_state(), AudioStreamState::Running);

    let pcm = [0u8; 64]; // 16 stereo S16 frames
    assert_eq!(engine.write_pcm(&pcm).unwrap(), 16);
    assert_eq!(engine.write_pcm(&[0u8; 3]), Err(HalError::InvalidAlignment));
    engine.pause_playback().unwrap();
    assert_eq!(engine.playback_state(), AudioStreamState::Paused);
    engine.stop_playback().unwrap();
    assert_eq!(engine.playback_state(), AudioStreamState::Closed);

    // Capture + DMA IRQ telemetry
    engine.prepare_capture(cfg).unwrap();
    engine.start_capture().unwrap();
    let mut cap_buf = [0u8; 40]; // 10 frames
    assert_eq!(engine.read_pcm(&mut cap_buf).unwrap(), 10);
    engine.record_dma_irq(true, false);
    assert_eq!(engine.telemetry().playback_frames, 16);
    assert_eq!(engine.telemetry().capture_frames, 10);
    assert_eq!(engine.telemetry().playback_underruns, 1);
    assert_eq!(engine.telemetry().irq_count, 1);

    // Dual-DMIC noise cancellation + fixed-point subtraction
    engine.set_dual_mic_nc(true, 24).unwrap();
    assert!(engine.dmic_nc_state().enabled);
    let mut primary = [2000i16, 4000, -2000, 1000];
    let secondary = [1000i16, 1000, -1000, 500];
    engine.apply_dual_mic_subtract_i16(&mut primary, &secondary);
    assert!(primary[0] < 2000);
    assert_eq!(engine.dmic_nc_state().processed_samples, 4);

    // Single-mic hardware rejects dual-mic NC
    let mut single_mic = AudioEngine::new(MockAudioHw::new(1));
    assert_eq!(
        single_mic.set_dual_mic_nc(true, 18),
        Err(HalError::Unsupported)
    );

    // Voice-call bridge
    engine.start_voice_call(16_000, true).unwrap();
    engine.set_voice_tx_mute(true);
    engine.record_voice_frames(320).unwrap();
    assert!(engine.voice_call_state().active);
    assert!(engine.voice_call_state().tx_muted);
    assert_eq!(engine.voice_call_state().frames_bridged, 320);
    engine.stop_voice_call().unwrap();
    assert!(!engine.voice_call_state().active);
}

// ============================================================================
// 3. Power / PMIC / Thermal / Charger CRTP Tests
// ============================================================================

struct MockPowerHw {
    supports_fan: bool,
    supports_haptics: bool,
    battery: BatteryTelemetry,
    zones: [ThermalZone; 2],
    mode: SystemPowerMode,
    programmed_watts: u16,
    charger_allowed: bool,
    backlight: u16,
    last_haptic: Option<(HapticEffect, u8)>,
    last_fan_duty: u8,
}

impl MockPowerHw {
    fn new(supports_fan: bool, supports_haptics: bool) -> Self {
        Self {
            supports_fan,
            supports_haptics,
            battery: BatteryTelemetry {
                soc_pct: 64,
                voltage_mv: 4120,
                current_ma: 3500,
                temp_decideg_c: 320,
                charging: true,
                fast_charge_watts: 45,
                cycle_count: 112,
            },
            zones: [
                ThermalZone {
                    name: "soc-pkg",
                    temp_decideg_c: 650,
                    throttle_decideg_c: 850,
                    fan_rpm: 2800,
                },
                ThermalZone {
                    name: "battery",
                    temp_decideg_c: 320,
                    throttle_decideg_c: 450,
                    fan_rpm: 0,
                },
            ],
            mode: SystemPowerMode::Balanced,
            programmed_watts: 0,
            charger_allowed: false,
            backlight: 0,
            last_haptic: None,
            last_fan_duty: 0,
        }
    }
}

impl DriverMeta for MockPowerHw {
    const NAME: &'static str = "mock-power-ctrl";
    const KIND: DriverKind = DriverKind::Power;
}

impl PowerHw for MockPowerHw {
    fn hw_descriptor(&self) -> PowerChipDescriptor {
        PowerChipDescriptor {
            name: "Apple-SMC-M5",
            vendor: "Apple",
            transport: PowerTransport::AppleSmcRtkit,
            mmio_base: 0x2_9040_0000,
            max_charge_watts: 140,
            supports_fan: self.supports_fan,
            supports_haptics: self.supports_haptics,
            supports_usb_pd: true,
            firmware_path: "/lib/firmware/apple/smc.bin",
        }
    }

    fn hw_read_battery(&mut self) -> Result<BatteryTelemetry, HalError> {
        Ok(self.battery)
    }

    fn hw_read_thermal_zones(&mut self, out: &mut [ThermalZone]) -> Result<usize, HalError> {
        let n = self.zones.len().min(out.len());
        out[..n].copy_from_slice(&self.zones[..n]);
        Ok(n)
    }

    fn hw_set_power_mode(&mut self, mode: SystemPowerMode) -> Result<(), HalError> {
        self.mode = mode;
        Ok(())
    }

    fn hw_set_charge_limit_watts(&mut self, watts: u16, enabled: bool) -> Result<(), HalError> {
        self.programmed_watts = watts;
        self.charger_allowed = enabled;
        Ok(())
    }

    fn hw_set_backlight(&mut self, level_12bit: u16) -> Result<(), HalError> {
        self.backlight = level_12bit;
        Ok(())
    }

    fn hw_trigger_haptics(
        &mut self,
        effect: HapticEffect,
        intensity_pct: u8,
    ) -> Result<(), HalError> {
        self.last_haptic = Some((effect, intensity_pct));
        Ok(())
    }

    fn hw_set_fan_duty(&mut self, duty_pct: u8) -> Result<u32, HalError> {
        self.last_fan_duty = duty_pct;
        Ok(duty_pct as u32 * 55)
    }
}

#[test]
fn power_engine_jeita_profiles_backlight_haptics_and_fan() {
    // Pure JEITA curve checks across all 6 temperature zones
    assert_eq!(compute_jeita_policy(-50, 100, 100).zone, JeitaZone::ColdCutoff);
    assert!(!compute_jeita_policy(-50, 100, 100).charging_allowed);
    assert_eq!(compute_jeita_policy(50, 100, 100).effective_watts, 25);
    assert_eq!(compute_jeita_policy(250, 100, 68).effective_watts, 68);
    assert_eq!(compute_jeita_policy(400, 100, 100).effective_watts, 65);
    assert_eq!(compute_jeita_policy(450, 100, 100).effective_watts, 25);
    assert_eq!(compute_jeita_policy(500, 100, 100).zone, JeitaZone::HotCutoff);
    assert_eq!(compute_jeita_policy(500, 100, 100).effective_watts, 0);

    let mut engine = PowerEngine::new(MockPowerHw::new(true, true));
    engine.set_power_mode(SystemPowerMode::Turbo).unwrap();
    assert_eq!(engine.power_mode(), SystemPowerMode::Turbo);
    assert_eq!(SystemPowerMode::Turbo.perf_budget_pct(), 100);
    assert_eq!(SystemPowerMode::UltraSaver.perf_budget_pct(), 25);

    // Optimal JEITA (32.0 C) with 100W user cap
    let p = engine.set_user_charge_limit_watts(100).unwrap();
    assert_eq!(p.zone, JeitaZone::Optimal);
    assert_eq!(p.effective_watts, 100);
    assert_eq!(engine.hw.programmed_watts, 100);
    assert!(engine.hw.charger_allowed);

    // Overheat JEITA cutoff (>48.0 C)
    engine.hw.battery.temp_decideg_c = 495;
    let p_hot = engine.apply_jeita_charger_control().unwrap();
    assert_eq!(p_hot.zone, JeitaZone::HotCutoff);
    assert_eq!(engine.hw.programmed_watts, 0);
    assert!(!engine.hw.charger_allowed);

    // Backlight clamping 0..=4095
    assert_eq!(engine.set_backlight(5000).unwrap(), BACKLIGHT_MAX);
    assert_eq!(engine.hw.backlight, BACKLIGHT_MAX);
    assert_eq!(engine.set_backlight(1024).unwrap(), 1024);

    // Haptics
    engine.trigger_haptics(HapticEffect::Click, 120).unwrap();
    assert_eq!(engine.hw.last_haptic, Some((HapticEffect::Click, 100)));
    assert_eq!(engine.haptics_triggered(), 1);

    // Fan curve interpolation (65.0 C is halfway between 55.0 C=35% and 75.0 C=75% => 55%)
    let (max_t, duty, rpm) = engine.poll_thermal_and_fan().unwrap();
    assert_eq!(max_t, 650);
    assert_eq!(duty, 55);
    assert_eq!(rpm, 55 * 55);
    assert!(!engine.is_thermally_throttled());

    // Push SoC zone past throttle threshold
    engine.hw.zones[0].temp_decideg_c = 890;
    let _ = engine.poll_thermal_and_fan().unwrap();
    assert!(engine.is_thermally_throttled());
    assert_eq!(evaluate_fan_curve(950, &kernel_driver_kit::power_crtp::DEFAULT_FAN_CURVE), 100);

    // Haptics rejected on platforms without actuator
    let mut no_hap = PowerEngine::new(MockPowerHw::new(false, false));
    assert_eq!(
        no_hap.trigger_haptics(HapticEffect::Tick, 50),
        Err(HalError::Unsupported)
    );
}

// ============================================================================
// 4. Display / VRR / Modesetting CRTP Tests
// ============================================================================

const MOCK_MODES: &[DisplayMode] = &[
    DisplayMode {
        width: 3120,
        height: 1440,
        refresh_hz: 120,
        min_vrr_hz: 1,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 1920,
        height: 1080,
        refresh_hz: 60,
        min_vrr_hz: 60,
        max_vrr_hz: 60,
        hdr_supported: false,
        bpc: 8,
    },
];

struct MockDisplayHw {
    supports_vrr: bool,
    supports_hdr: bool,
    last_mode: Option<DisplayMode>,
    last_vrr_hz: u32,
    last_fb: PhysAddr,
    last_nits: u16,
    last_dpms: DpmsState,
}

impl MockDisplayHw {
    fn new(supports_vrr: bool, supports_hdr: bool) -> Self {
        Self {
            supports_vrr,
            supports_hdr,
            last_mode: None,
            last_vrr_hz: 60,
            last_fb: PhysAddr::new(0),
            last_nits: 0,
            last_dpms: DpmsState::On,
        }
    }
}

impl DriverMeta for MockDisplayHw {
    const NAME: &'static str = "mock-qcom-mdss";
    const KIND: DriverKind = DriverKind::Display;
}

impl DisplayHw for MockDisplayHw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        DisplayChipDescriptor {
            name: "Qcom-MDSS-DSI-LTPO",
            vendor: "Qualcomm",
            transport: DisplayTransport::QcomMdssDsi,
            mmio_base: 0x0AE0_0000,
            max_pipes: 2,
            max_width: 3840,
            max_height: 2160,
            max_refresh_hz: 120,
            supports_vrr: self.supports_vrr,
            supports_hdr: self.supports_hdr,
            firmware_path: "",
        }
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        MOCK_MODES
    }

    fn hw_set_mode(
        &mut self,
        _pipe: u8,
        mode: DisplayMode,
        _format: PixelFormat,
    ) -> Result<(), HalError> {
        self.last_mode = Some(mode);
        self.last_vrr_hz = mode.refresh_hz;
        Ok(())
    }

    fn hw_set_vrr_refresh(&mut self, _pipe: u8, refresh_hz: u32) -> Result<(), HalError> {
        self.last_vrr_hz = refresh_hz;
        Ok(())
    }

    fn hw_page_flip(
        &mut self,
        _pipe: u8,
        fb_phys: PhysAddr,
        _stride_bytes: u32,
    ) -> Result<(), HalError> {
        self.last_fb = fb_phys;
        Ok(())
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        self.last_nits = nits;
        Ok(())
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        self.last_dpms = state;
        Ok(())
    }
}

#[test]
fn display_engine_modeset_vrr_page_flip_brightness_and_dpms() {
    let mut engine = DisplayEngine::with_nit_range(MockDisplayHw::new(true, true), 2, 2600);

    // Select 10-bit HDR LTPO mode
    let mode = engine
        .select_mode_index(0, 0, PixelFormat::Xbgr2101010)
        .expect("select HDR VRR mode");
    assert_eq!(mode.width, 3120);
    assert!(engine.is_vrr_enabled());
    assert!(engine.is_hdr_enabled());

    // VRR dynamic refresh switching + clamping
    assert_eq!(engine.set_vrr_refresh(24).unwrap(), 24);
    assert_eq!(engine.hw.last_vrr_hz, 24);
    assert_eq!(engine.set_vrr_refresh(240).unwrap(), 120);
    assert_eq!(engine.set_vrr_refresh(0).unwrap(), 1);

    // Page flip validation & vblank counter
    let min_stride = 3120 * 4;
    assert_eq!(
        engine.page_flip(PhysAddr::new(0x1000_0004), min_stride),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        engine.page_flip(PhysAddr::new(0x1000_0000), min_stride - 4),
        Err(HalError::InvalidAlignment)
    );
    let vb1 = engine
        .page_flip(PhysAddr::new(0x1000_0000), min_stride)
        .unwrap();
    assert_eq!(vb1, 1);
    assert_eq!(engine.page_flip_count(), 1);
    assert_eq!(engine.on_vblank_irq(), 2);

    // Brightness 12-bit -> nit mapping
    assert_eq!(brightness_level_to_nits(0, 2, 2600), 0);
    assert_eq!(brightness_level_to_nits(DISPLAY_BRIGHTNESS_MAX, 2, 2600), 2600);
    let nits = engine.set_brightness_level(DISPLAY_BRIGHTNESS_MAX).unwrap();
    assert_eq!(nits, 2600);
    assert_eq!(engine.hw.last_nits, 2600);

    // DPMS Off blocks page flips
    engine.set_dpms(DpmsState::Off).unwrap();
    assert_eq!(engine.dpms(), DpmsState::Off);
    assert_eq!(
        engine.page_flip(PhysAddr::new(0x1000_0000), min_stride),
        Err(HalError::Unsupported)
    );

    // Non-HDR display rejects Xbgr2101010
    let mut sdr_only = DisplayEngine::new(MockDisplayHw::new(false, false));
    assert_eq!(
        sdr_only.select_mode_index(0, 0, PixelFormat::Xbgr2101010),
        Err(HalError::Unsupported)
    );
}

// ============================================================================
// 5. Camera & ISP Pipeline CRTP Tests
// ============================================================================

const MOCK_SENSORS: &[CameraSensorDescriptor] = &[
    CameraSensorDescriptor {
        name: "Samsung-HP2-200MP",
        facing: CameraFacing::BackMain,
        megapixels: 200,
        max_width: 8192,
        max_height: 6144,
        max_fps: 60,
        has_ois: true,
        has_af: true,
        i2c_addr_or_ep: 0x10,
        firmware_path: "/lib/firmware/qcom/camss_hp2.bin",
    },
    CameraSensorDescriptor {
        name: "Sony-IMX564-UW",
        facing: CameraFacing::BackUltrawide,
        megapixels: 50,
        max_width: 4096,
        max_height: 3072,
        max_fps: 60,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x1A,
        firmware_path: "/lib/firmware/qcom/camss_uw.bin",
    },
];

struct MockCameraHw {
    opened: Option<u8>,
    streaming: bool,
    dual_sync: bool,
    last_ctrl: CameraControls,
    enqueued_count: usize,
}

impl MockCameraHw {
    fn new() -> Self {
        Self {
            opened: None,
            streaming: false,
            dual_sync: false,
            last_ctrl: CameraControls::DEFAULT,
            enqueued_count: 0,
        }
    }
}

impl DriverMeta for MockCameraHw {
    const NAME: &'static str = "mock-spectra-camss";
    const KIND: DriverKind = DriverKind::Camera;
}

impl CameraHw for MockCameraHw {
    fn hw_descriptor(&self) -> CameraSubsystemDescriptor {
        CameraSubsystemDescriptor {
            name: "Qualcomm-Spectra-ISP",
            vendor: "Qualcomm",
            transport: CameraTransport::QcomSpectraCamss,
            mmio_base: 0x0AC0_0000,
            sensors: MOCK_SENSORS,
            supports_dual_sync: true,
            firmware_path: "/lib/firmware/qcom/sm8750/CAMERA_ICP.elf",
        }
    }

    fn hw_open_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        self.opened = Some(sensor_idx);
        Ok(())
    }

    fn hw_close_sensor(&mut self, _sensor_idx: u8) -> Result<(), HalError> {
        self.opened = None;
        self.streaming = false;
        Ok(())
    }

    fn hw_set_stream(
        &mut self,
        _sensor_idx: u8,
        _width: u32,
        _height: u32,
        _fps: u16,
        enable: bool,
    ) -> Result<(), HalError> {
        self.streaming = enable;
        Ok(())
    }

    fn hw_apply_controls(
        &mut self,
        _sensor_idx: u8,
        controls: CameraControls,
    ) -> Result<(), HalError> {
        self.last_ctrl = controls;
        Ok(())
    }

    fn hw_enqueue_frame_buf(
        &mut self,
        _sensor_idx: u8,
        _buf_phys: PhysAddr,
    ) -> Result<(), HalError> {
        self.enqueued_count += 1;
        Ok(())
    }

    fn hw_set_dual_sync(
        &mut self,
        _primary_idx: u8,
        _secondary_idx: u8,
        enable: bool,
    ) -> Result<(), HalError> {
        self.dual_sync = enable;
        Ok(())
    }
}

#[test]
fn camera_engine_streaming_dual_sync_and_awb_srgb() {
    let mut engine = CameraEngine::new(MockCameraHw::new());
    let main_idx = engine
        .find_sensor_by_facing(CameraFacing::BackMain)
        .expect("find BackMain");
    let uw_idx = engine
        .find_sensor_by_facing(CameraFacing::BackUltrawide)
        .expect("find BackUltrawide");

    let sensor = engine.open(main_idx).unwrap();
    assert_eq!(sensor.megapixels, 200);
    assert_eq!(engine.state(), CameraSessionState::Open);

    // Controls
    engine.set_exposure_iso(8_333, 400).unwrap();
    engine
        .set_awb(CameraAwbGains {
            r_q8: 320,
            g_q8: 256,
            b_q8: 300,
        })
        .unwrap();
    engine.set_af_ois(700, true).unwrap();
    assert_eq!(engine.controls().iso, 400);
    assert_eq!(engine.controls().af_position, 700);
    assert!(engine.controls().ois_enabled);

    // Stream start + validation
    assert_eq!(
        engine.start_stream(9999, 9999, 30),
        Err(HalError::InvalidAlignment)
    );
    engine.start_stream(4096, 3072, 60).unwrap();
    assert_eq!(engine.state(), CameraSessionState::Streaming);

    // Dual-sync + frame ring accounting
    engine.start_dual_sync(main_idx, uw_idx).unwrap();
    assert!(engine.dual_sync().active);
    engine.enqueue_frame_buffer(PhysAddr::new(0x4000_0000)).unwrap();
    engine.enqueue_frame_buffer(PhysAddr::new(0x4020_0000)).unwrap();
    assert_eq!(engine.queued_buffers(), 2);

    assert_eq!(engine.complete_frame(), Some(PhysAddr::new(0x4000_0000)));
    assert_eq!(engine.frames_captured(), 1);
    assert_eq!(engine.dual_sync().synced_frames, 1);

    engine.close().unwrap();
    assert_eq!(engine.state(), CameraSessionState::Closed);
    assert!(!engine.dual_sync().active);

    // Pure no_std AWB + IEC 61966-2-1 sRGB pixel helper checks
    assert_eq!(apply_awb_srgb_pixel(0, 0, 0, CameraAwbGains::UNITY), [0, 0, 0, 255]);
    assert_eq!(
        apply_awb_srgb_pixel(1023, 1023, 1023, CameraAwbGains::UNITY),
        [255, 255, 255, 255]
    );
    // Mid-linear (512/1023 ~ 0.5) lifts to ~188 in sRGB gamma
    let mid = apply_awb_srgb_pixel(512, 512, 512, CameraAwbGains::UNITY);
    assert!(mid[0] >= 184 && mid[0] <= 192 && mid[0] == mid[1] && mid[1] == mid[2]);
    // Boosted red gain lifts R above G
    let warm = apply_awb_srgb_pixel(
        256,
        256,
        256,
        CameraAwbGains {
            r_q8: 512,
            g_q8: 256,
            b_q8: 128,
        },
    );
    assert!(warm[0] > warm[1] && warm[1] > warm[2]);
}

// ============================================================================
// 6. HID / Touch / Keyboard / Stylus CRTP Tests
// ============================================================================

struct MockHidHw {
    contacts: [TouchContact; 2],
    contact_count: usize,
    stylus: Option<StylusSample>,
    keys: [Option<HidKeyEvent>; 2],
    key_idx: usize,
}

impl MockHidHw {
    fn new() -> Self {
        Self {
            contacts: [
                TouchContact {
                    id: 1,
                    x: 100,
                    y: 200,
                    pressure: 2048,
                    active: true,
                },
                TouchContact {
                    id: 2,
                    x: 900,
                    y: 1800,
                    pressure: 5000, // exceeds max_pressure -> clamped to 4096
                    active: true,
                },
            ],
            contact_count: 2,
            stylus: Some(StylusSample {
                x: 500,
                y: 1000,
                pressure: 3072,
                tilt_x: -15,
                tilt_y: 20,
                hover: false,
                button_pressed: true,
                tip_down: true,
            }),
            keys: [
                Some(HidKeyEvent {
                    scancode: 0x04,
                    pressed: true,
                    modifiers: MOD_CTRL | MOD_SHIFT,
                }),
                Some(HidKeyEvent {
                    scancode: 0x04,
                    pressed: false,
                    modifiers: MOD_CTRL | MOD_SHIFT,
                }),
            ],
            key_idx: 0,
        }
    }
}

impl DriverMeta for MockHidHw {
    const NAME: &'static str = "mock-wacom-spen-hid";
    const KIND: DriverKind = DriverKind::Hid;
}

impl HidHw for MockHidHw {
    fn hw_descriptor(&self) -> HidChipDescriptor {
        HidChipDescriptor {
            name: "Wacom-W9020-EMR",
            vendor: "Wacom",
            transport: HidTransport::WacomEmrI2c,
            kind: HidKind::Stylus,
            bus_base: 0x00A9_4000,
            addr_or_cs: 0x56,
            max_contacts: 10,
            max_x: 1000,
            max_y: 2000,
            supports_pressure: true,
            max_pressure: 4096,
            firmware_path: "/lib/firmware/wacom/w9020_s25u.fw",
        }
    }

    fn hw_poll_contacts(&mut self, out: &mut [TouchContact]) -> Result<usize, HalError> {
        let n = self.contact_count.min(out.len());
        out[..n].copy_from_slice(&self.contacts[..n]);
        Ok(n)
    }

    fn hw_poll_stylus(&mut self) -> Result<Option<StylusSample>, HalError> {
        Ok(self.stylus.take())
    }

    fn hw_poll_key(&mut self) -> Result<Option<HidKeyEvent>, HalError> {
        if self.key_idx < self.keys.len() {
            let ev = self.keys[self.key_idx];
            self.key_idx += 1;
            return Ok(ev);
        }
        Ok(None)
    }
}

#[test]
fn hid_engine_contacts_rotation_stylus_and_keyboard() {
    let mut engine = HidEngine::new(MockHidHw::new());
    engine.init().unwrap();
    assert!(engine.is_initialized());

    // 90-degree clockwise rotation: (x, y) -> (max_y - y, x)
    engine.set_rotation(HidRotation::Deg90);
    assert_eq!(engine.transform_coords(100, 200), (1800, 100));

    // Normalized coords at midpoint (500, 1000) -> (1000, 500) in rotated (2000 x 1000) space
    let norm = engine.normalize_coords(500, 1000);
    assert!((norm.x_q16 as i32 - 32768).abs() <= 1);
    assert!((norm.y_q16 as i32 - 32768).abs() <= 1);
    assert_eq!(engine.normalize_pressure(4096), 65535);
    assert_eq!(engine.normalize_pressure(2048), 32768);

    // Poll contacts with rotation + pressure clamp
    let n = engine.poll_contacts().unwrap();
    assert_eq!(n, 2);
    let c0 = engine.contacts()[0].unwrap();
    let c1 = engine.contacts()[1].unwrap();
    assert_eq!((c0.x, c0.y, c0.pressure), (1800, 100, 2048));
    assert_eq!((c1.x, c1.y, c1.pressure), (200, 900, 4096));

    // Poll stylus into ring & pop
    let s = engine.poll_stylus().unwrap().unwrap();
    assert_eq!((s.x, s.y, s.pressure), (1000, 500, 3072));
    assert!(s.tip_down && s.button_pressed);
    assert_eq!(engine.stylus_pending(), 1);
    assert_eq!(engine.pop_stylus(), Some(s));
    assert_eq!(engine.stylus_pending(), 0);

    // Poll keyboard events into ring & pop FIFO
    assert_eq!(engine.poll_keys().unwrap(), 2);
    let k0 = engine.pop_key().unwrap();
    let k1 = engine.pop_key().unwrap();
    assert!(k0.pressed && !k1.pressed);
    assert_eq!(k0.modifiers, MOD_CTRL | MOD_SHIFT);
    assert_eq!(engine.keys_pending(), 0);
    assert_eq!(engine.total_events(), 5);

    // Sleep suppresses polling
    engine.set_power(false).unwrap();
    assert_eq!(engine.poll_contacts().unwrap(), 0);
}
