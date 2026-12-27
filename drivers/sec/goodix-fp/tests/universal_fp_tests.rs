use drv_goodix_fp::*;
use kernel_driver_kit::sec_crtp::{
    ProtectionClass, SecurityCapabilities, SecurityEngine, SecurityHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

fn synth_ridge_frame(seed: u32, noise: u32) -> RawFpFrame {
    let mut pixels = [0u16; FP_IMG_PIXELS];
    let cx = 8 + ((seed * 5) % 16) as i32;
    let cy = 8 + ((seed * 7) % 16) as i32;
    let mode = seed % 4;
    let mut rng = noise.wrapping_mul(0x9E37_79B9) ^ 0x5A5A_4321;

    for y in 0..FP_IMG_HEIGHT {
        for x in 0..FP_IMG_WIDTH {
            let dx = x as i32 - cx;
            let dy = y as i32 - cy;
            let phase = match mode {
                0 => ((dx * dx + dy * dy) / 3) + dx,
                1 => (dx * 3 + dy * 2) + ((dx * dy) / 16),
                2 => (dx * 2 - dy * 4) + ((dy * dy) / 20),
                _ => (dx * 4 + dy) - ((dx * dx) / 18),
            };
            let wave = match (phase.rem_euclid(6)) as u16 {
                0 => 14_000,
                1 => 26_000,
                2 => 44_000,
                3 => 50_000,
                4 => 36_000,
                _ => 20_000,
            };
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let jitter = ((rng >> 22) as i32) - 512;
            pixels[y * FP_IMG_WIDTH + x] = (wave as i32 + jitter).clamp(0, 65535) as u16;
        }
    }
    RawFpFrame {
        pixels,
        exposure_us: 4500,
        hbm_brightness: 4095,
    }
}

struct TestSecHw;
impl DriverMeta for TestSecHw {
    const NAME: &'static str = "test-sec-fp";
    const KIND: DriverKind = DriverKind::Security;
}
impl SecurityHw for TestSecHw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            vendor: "DinoForge",
            chip_name: "Enclave",
            hw_tpm2: false,
            amd_sev_snp: false,
            apple_sep_pac: true,
            measured_boot: true,
            hw_rng: true,
        }
    }
    fn hw_random_32(&mut self) -> [u8; 32] {
        [0x33; 32]
    }
    fn hw_derive_huk(&mut self) -> [u8; 32] {
        [0xCC; 32]
    }
    fn hw_extend_pcr(&mut self, _pcr_index: u8, _digest: &[u8; 32]) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], _nonce: &[u8; 16]) -> [u8; 32] {
        *pcr_root
    }
}

#[test]
fn fingerprint_descriptor_registry_covers_sm7635_s25u_ultrasonic_and_apple_touch_id() {
    assert_eq!(FINGERPRINT_CHIP_REGISTRY.len(), 3);

    let goodix = lookup_fp_profile("SM7635").expect("Goodix SM7635");
    assert_eq!(*goodix, GOODIX_OPTICAL_SM7635);
    assert_eq!(goodix.tech, FpSensingTech::OpticalUnderDisplay);
    assert_eq!(goodix.transport, FpBusTransport::QualcommQupSpi);
    assert_eq!(goodix.bus_mmio_base, 0x00A8_0000);
    assert!(goodix.requires_oled_hbm);
    assert!(!goodix.supports_3d_depth);
    assert!(!goodix.supports_wet_finger);

    let sonic = lookup_fp_profile("SM8750").expect("Qualcomm 3D Sonic Gen 2");
    assert_eq!(*sonic, QCOM_3D_SONIC_GEN2_SM8750);
    assert_eq!(sonic.tech, FpSensingTech::Ultrasonic3D);
    assert_eq!(sonic.transport, FpBusTransport::QualcommQupSpiQsee);
    assert_eq!(sonic.bus_mmio_base, 0x00A8_0000);
    assert!(!sonic.requires_oled_hbm);
    assert!(sonic.supports_3d_depth);
    assert!(sonic.supports_wet_finger);
    assert!(sonic.hardware_enclave_match);
    assert!(sonic.platform.contains("SM-S938W"));

    let touch_id = lookup_fp_profile("apple-touch-id").expect("Apple Touch ID M5");
    assert_eq!(*touch_id, APPLE_TOUCH_ID_M5);
    assert_eq!(touch_id.tech, FpSensingTech::CapacitiveTouchId);
    assert_eq!(touch_id.transport, FpBusTransport::AppleSpiSep);
    assert!(!touch_id.requires_oled_hbm);
    assert!(touch_id.hardware_enclave_match);
    assert!(touch_id.platform.contains("M5 Max"));
}

#[test]
fn universal_fp_hw_runs_ultrasonic_s25u_and_touch_id_m5_on_shared_biometric_engine() {
    assert_eq!(UniversalFpHw::<QupGeniSpiMaster>::NAME, "universal-fp");
    assert_eq!(UniversalFpHw::<QupGeniSpiMaster>::KIND, DriverKind::Security);

    // 1. Samsung Galaxy S25 Ultra Qualcomm 3D Sonic Gen 2 (Ultrasonic + wet-finger + QSEE)
    let mut sonic_hw = UniversalFpHw::new(&QCOM_3D_SONIC_GEN2_SM8750, None);
    assert!(sonic_hw.wet_finger_mode());
    let f_enroll = synth_ridge_frame(0, 11);
    let f_probe = synth_ridge_frame(0, 77);
    let f_impostor = synth_ridge_frame(2, 55);

    sonic_hw.stage_frame(f_enroll);
    let mut sonic_eng = GoodixFpEngine::new(sonic_hw, &[0x25; 32]);
    let chip_id = sonic_eng.probe_and_init().expect("probe 3D Sonic Gen 2");
    assert_eq!(chip_id, QCOM_3D_SONIC_GEN2_SM8750.chip_id);

    let captured0 = sonic_eng
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("ultrasonic capture");
    // Ultrasonic must NOT flash OLED HBM!
    assert_eq!(captured0.hbm_brightness, 0);
    assert_eq!(sonic_eng.hw.acoustic_depth_scans(), 1);
    assert_eq!(sonic_eng.hw.enclave_attestations(), 1);

    sonic_eng
        .enroll_finger(1000, 0, &captured0)
        .expect("enroll ultrasonic finger");

    // Re-capture noisy same finger through wet-finger ultrasonic pipeline -> match + vault unlock
    sonic_eng.hw.stage_frame(f_probe);
    let captured_probe = sonic_eng
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("ultrasonic probe capture");
    let nonce = [0x99u8; 16];
    let token = sonic_eng
        .verify_and_issue_vault_token(1000, &captured_probe, &nonce)
        .expect("ultrasonic vault token");
    assert_eq!(token.chip_id, QCOM_3D_SONIC_GEN2_SM8750.chip_id);

    let mut sec = SecurityEngine::new(TestSecHw);
    sonic_eng
        .unlock_security_engine_vault(&mut sec, &token, &nonce, b"s25u-vault-secret")
        .expect("unlock S25U vault");
    assert!(sec.key_for(ProtectionClass::UserVaultA, 1000).is_some());

    // Impostor rejected
    assert_eq!(
        sonic_eng.verify_finger(1000, &f_impostor),
        Err(HalError::Unsupported)
    );

    // 2. Apple M5 Max Touch ID (Capacitive + SEP enclave match)
    let mut apple_hw = UniversalFpHw::new(&APPLE_TOUCH_ID_M5, None);
    assert!(!apple_hw.wet_finger_mode());
    assert_eq!(apple_hw.set_wet_finger_mode(true), Err(HalError::Unsupported));
    apple_hw.stage_frame(f_enroll);

    let mut apple_eng = GoodixFpEngine::new(apple_hw, &[0xA5; 32]);
    assert_eq!(
        apple_eng.probe_and_init().expect("probe Touch ID"),
        APPLE_TOUCH_ID_M5.chip_id
    );
    let cap_apple = apple_eng
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("capture Touch ID");
    assert_eq!(cap_apple.hbm_brightness, 0);
    assert_eq!(apple_eng.hw.enclave_attestations(), 1);
    apple_eng
        .enroll_finger(501, 1, &cap_apple)
        .expect("enroll Touch ID");
    assert_eq!(apple_eng.verify_finger(501, &f_probe), Ok(1));

    // 3. Goodix Optical SM7635 via UniversalFpHw retains OLED HBM illumination
    let mut opt_hw = UniversalFpHw::new(&GOODIX_OPTICAL_SM7635, None);
    opt_hw.stage_frame(f_enroll);
    let mut opt_eng = GoodixFpEngine::new(opt_hw, &[0x76; 32]);
    assert_eq!(
        opt_eng.probe_and_init().expect("probe Goodix optical"),
        GOODIX_OPTICAL_SM7635.chip_id
    );
    let cap_opt = opt_eng
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("capture optical");
    assert_eq!(cap_opt.hbm_brightness, ExposureConfig::DEFAULT_OPTICAL.hbm_brightness);
}
