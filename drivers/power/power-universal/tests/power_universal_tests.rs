use drv_power_universal::{
    AMD_STRIX_HALO_ACPI_SMU, AMD_STRIX_HALO_CTDP_MAX_W, AMD_STRIX_HALO_CTDP_MIN_W,
    APPLE_M5_MAX_SMC, APPLE_SMC_RTKIT_ENDPOINT, POWER_REG_BACKLIGHT_12B, POWER_REG_CHARGE_ENABLE,
    POWER_REG_CHARGE_LIMIT_W, POWER_REG_CTDP_WATTS, POWER_REG_FAN_DUTY, POWER_REG_FAN_RPM,
    POWER_REG_HAPTICS_EFFECT, POWER_REG_HAPTICS_INTENSITY, POWER_REG_WIRELESS_QI2_W,
    QCOM_SM7635_PMIC, QCOM_SM8750_PMIC, SMC_KEY_BACKLIGHT, SMC_KEY_CHARGE_LIMIT,
    SMC_KEY_FAN0_TARGET, SMC_KEY_FAN1_TARGET, SMC_KEY_POWER_MODE, UniversalPowerDevice,
    UniversalPowerHw, lookup_by_name, lookup_by_transport, open_power_by_name, open_power_device,
    registry,
};
use kernel_driver_kit::power_crtp::{
    BACKLIGHT_MAX, BatteryTelemetry, HapticEffect, JeitaZone, PowerTransport, SystemPowerMode,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

#[test]
fn registry_and_descriptors_cover_all_four_platforms() {
    assert_eq!(UniversalPowerHw::NAME, "power-universal");
    assert_eq!(UniversalPowerHw::KIND, DriverKind::Power);
    assert_eq!(registry().len(), 4);

    assert_eq!(lookup_by_name("amd-strix-halo-acpi-smu"), Some(&AMD_STRIX_HALO_ACPI_SMU));
    assert_eq!(lookup_by_name("apple-m5-max-smc"), Some(&APPLE_M5_MAX_SMC));
    assert_eq!(lookup_by_name("qcom-sm8750-pmic"), Some(&QCOM_SM8750_PMIC));
    assert_eq!(lookup_by_name("qcom-sm7635-pmic"), Some(&QCOM_SM7635_PMIC));
    assert_eq!(lookup_by_name("unknown-pmic"), None);

    assert_eq!(
        lookup_by_transport(PowerTransport::AmdAcpiEcSmu),
        Some(&AMD_STRIX_HALO_ACPI_SMU)
    );
    assert_eq!(
        lookup_by_transport(PowerTransport::AppleSmcRtkit),
        Some(&APPLE_M5_MAX_SMC)
    );
    assert_eq!(
        lookup_by_transport(PowerTransport::QcomPmicGlink),
        Some(&QCOM_SM8750_PMIC)
    );

    assert_eq!(AMD_STRIX_HALO_ACPI_SMU.max_charge_watts, 140);
    assert!(AMD_STRIX_HALO_ACPI_SMU.supports_fan);
    assert!(AMD_STRIX_HALO_ACPI_SMU.supports_usb_pd);

    assert_eq!(APPLE_M5_MAX_SMC.max_charge_watts, 140);
    assert!(APPLE_M5_MAX_SMC.supports_fan);

    assert_eq!(QCOM_SM8750_PMIC.max_charge_watts, 45);
    assert!(QCOM_SM8750_PMIC.supports_haptics);
    assert!(!QCOM_SM8750_PMIC.supports_fan);

    assert_eq!(QCOM_SM7635_PMIC.max_charge_watts, 68);
    assert!(QCOM_SM7635_PMIC.supports_haptics);
    assert!(!QCOM_SM7635_PMIC.supports_fan);
}

#[test]
fn amd_strix_halo_ctdp_fan_curve_and_mmio_programming() {
    let mut mock_mmio = [0u32; 32];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dev: UniversalPowerDevice = open_power_device(&AMD_STRIX_HALO_ACPI_SMU, Some(base));
    assert!(dev.hw.is_mmio_attached());

    // cTDP scales from 45W (UltraSaver) to 120W (Turbo)
    dev.set_power_mode(SystemPowerMode::UltraSaver).unwrap();
    assert_eq!(dev.hw.active_ctdp_watts(), AMD_STRIX_HALO_CTDP_MIN_W);
    assert_eq!(mock_mmio[(POWER_REG_CTDP_WATTS / 4) as usize], 45);

    dev.set_power_mode(SystemPowerMode::Turbo).unwrap();
    assert_eq!(dev.hw.active_ctdp_watts(), AMD_STRIX_HALO_CTDP_MAX_W);
    assert_eq!(mock_mmio[(POWER_REG_CTDP_WATTS / 4) as usize], 120);

    // Thermal polling drives fan curve & writes MMIO duty/RPM
    dev.hw.set_thermal_zone_temp(0, 780).unwrap();
    let (hottest, duty, rpm) = dev.poll_thermal_and_fan().unwrap();
    assert_eq!(hottest, 780);
    assert_eq!(duty, 80);
    assert!(rpm > 4000);
    assert_eq!(mock_mmio[(POWER_REG_FAN_DUTY / 4) as usize], 80);
    assert_eq!(mock_mmio[(POWER_REG_FAN_RPM / 4) as usize], rpm);
    assert!(!dev.is_thermally_throttled());

    // 140W USB4 PD charging + backlight clamping
    let policy = dev.apply_jeita_charger_control().unwrap();
    assert_eq!(policy.zone, JeitaZone::Optimal);
    assert_eq!(policy.effective_watts, 140);
    assert_eq!(mock_mmio[(POWER_REG_CHARGE_LIMIT_W / 4) as usize], 140);
    assert_eq!(mock_mmio[(POWER_REG_CHARGE_ENABLE / 4) as usize], 1);

    assert_eq!(dev.set_backlight(5000).unwrap(), BACKLIGHT_MAX);
    assert_eq!(mock_mmio[(POWER_REG_BACKLIGHT_12B / 4) as usize], BACKLIGHT_MAX as u32);

    // Desktop/laptop APU does not expose mobile LRA haptics
    assert_eq!(dev.trigger_haptics(HapticEffect::Click, 80), Err(HalError::Unsupported));
}

#[test]
fn apple_m5_max_smc_dispatches_rtkit_mailbox_messages() {
    let mut dev = open_power_by_name("apple-m5-max-smc", None).unwrap();
    assert!(dev.hw.rtkit_mailbox().is_some());
    assert!(!dev.hw.is_mmio_attached());

    dev.set_power_mode(SystemPowerMode::Performance).unwrap();
    dev.set_user_charge_limit_watts(140).unwrap();
    dev.set_backlight(3000).unwrap();

    // Heat up SoC to trigger dual-fan curve (F0Tg + F1Tg)
    dev.hw.set_thermal_zone_temp(0, 820).unwrap();
    let (hottest, duty, rpm_left) = dev.poll_thermal_and_fan().unwrap();
    assert_eq!(hottest, 820);
    assert_eq!(duty, 70);
    assert!(rpm_left > 4000);
    assert!(dev.hw.secondary_fan_rpm() > rpm_left);

    let mbox = dev.hw.rtkit_mailbox().unwrap();
    let history = mbox.tx_history();
    assert_eq!(history.len(), 5);
    assert_eq!(history[0].endpoint(), APPLE_SMC_RTKIT_ENDPOINT);
    assert_eq!((history[0].msg0 >> 32) as u32, SMC_KEY_POWER_MODE);
    assert_eq!((history[1].msg0 >> 32) as u32, SMC_KEY_CHARGE_LIMIT);
    assert_eq!((history[2].msg0 >> 32) as u32, SMC_KEY_BACKLIGHT);
    assert_eq!((history[3].msg0 >> 32) as u32, SMC_KEY_FAN0_TARGET);
    assert_eq!((history[4].msg0 >> 32) as u32, SMC_KEY_FAN1_TARGET);
}

#[test]
fn qcom_sm8750_s25_ultra_45w_sfc_qi2_jeita_and_haptics() {
    let mut mock_mmio = [0u32; 32];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut s25 = open_power_device(&QCOM_SM8750_PMIC, Some(base));

    // Optimal battery temp -> full 45W Super Fast Charging 2.0
    let policy = s25.apply_jeita_charger_control().unwrap();
    assert_eq!(policy.zone, JeitaZone::Optimal);
    assert_eq!(policy.effective_watts, 45);
    assert_eq!(mock_mmio[(POWER_REG_CHARGE_LIMIT_W / 4) as usize], 45);

    // Qi2 magnetic wireless charging up to 15W
    assert_eq!(s25.hw.set_qi2_wireless_watts(25).unwrap(), 15);
    assert_eq!(mock_mmio[(POWER_REG_WIRELESS_QI2_W / 4) as usize], 15);

    // LRA haptics
    s25.trigger_haptics(HapticEffect::DoubleClick, 90).unwrap();
    assert_eq!(s25.haptics_triggered(), 1);
    assert_eq!(s25.hw.last_haptic_effect(), Some(HapticEffect::DoubleClick));
    assert_eq!(mock_mmio[(POWER_REG_HAPTICS_EFFECT / 4) as usize], 3);
    assert_eq!(mock_mmio[(POWER_REG_HAPTICS_INTENSITY / 4) as usize], 90);

    // Warm battery (41.0 C) -> JEITA throttles to 65% of 45W = 29W
    s25.hw.set_battery_telemetry(BatteryTelemetry {
        soc_pct: 60,
        voltage_mv: 4200,
        current_ma: 2500,
        temp_decideg_c: 410,
        charging: true,
        fast_charge_watts: 45,
        cycle_count: 20,
    });
    let warm = s25.apply_jeita_charger_control().unwrap();
    assert_eq!(warm.zone, JeitaZone::Warm);
    assert_eq!(warm.effective_watts, 29);
    assert_eq!(mock_mmio[(POWER_REG_CHARGE_LIMIT_W / 4) as usize], 29);
}

#[test]
fn qcom_sm7635_moto_edge70_fusion_68w_turbopower_and_hot_cutoff() {
    let mut moto = open_power_device(&QCOM_SM7635_PMIC, None);

    // Qi2 wireless is not supported on SM7635 Edge 70 Fusion
    assert_eq!(moto.hw.set_qi2_wireless_watts(15), Err(HalError::Unsupported));

    // Optimal charging -> full 68W TurboPower
    let opt = moto.apply_jeita_charger_control().unwrap();
    assert_eq!(opt.effective_watts, 68);
    assert_eq!(moto.hw.active_charge_limit_watts(), 68);

    // Hot cutoff (> 48.0 C) -> charging immediately suspended (0W)
    moto.hw.set_battery_telemetry(BatteryTelemetry {
        soc_pct: 55,
        voltage_mv: 4180,
        current_ma: 0,
        temp_decideg_c: 500,
        charging: true,
        fast_charge_watts: 68,
        cycle_count: 5,
    });
    let cutoff = moto.apply_jeita_charger_control().unwrap();
    assert_eq!(cutoff.zone, JeitaZone::HotCutoff);
    assert!(!cutoff.charging_allowed);
    assert_eq!(cutoff.effective_watts, 0);
    assert_eq!(moto.hw.active_charge_limit_watts(), 0);
    assert!(!moto.hw.charger_enabled());

    // LRA haptics works, fan stays 0 RPM
    moto.trigger_haptics(HapticEffect::Ring, 75).unwrap();
    assert_eq!(moto.haptics_triggered(), 1);
    let (_, fan_duty, fan_rpm) = moto.poll_thermal_and_fan().unwrap();
    assert_eq!(fan_duty, 0);
    assert_eq!(fan_rpm, 0);
}

// ============================================================================
// Real-Silicon Leaf Driver Register & Wire-Protocol Tests
// ============================================================================

#[test]
fn amd_smu_ec_real_c2p_mailbox_cppc_and_acpi_ec_framing() {
    use drv_power_universal::devices::amd_smu_ec::{
        AmdSmuEcHw, EC_ADDR_BACKLIGHT_HI, EC_ADDR_BACKLIGHT_LO, EC_ADDR_CHARGE_ENABLE,
        EC_ADDR_CHARGE_LIMIT_W, EC_ADDR_FAN_DUTY, EC_CMD_READ, EC_CMD_WRITE, EC_MMIO_DATA_OFF,
        EC_MMIO_SC_OFF, EC_SC_IBF, EC_SC_OBF, MP1_SMN_C2PMSG_66, MP1_SMN_C2PMSG_82,
        MP1_SMN_C2PMSG_90, MSR_AMD_CPPC_REQ, SMU_BAR_MSG_OFF, SMU_BAR_PARAM_OFF,
        SMU_MSG_SET_FAST_LIMIT, SMU_MSG_SET_SLOW_LIMIT, SMU_MSG_SET_STAPM_LIMIT,
        decode_amd_cppc_req, encode_amd_cppc_req, open_amd_smu_ec,
    };

    assert_eq!(AmdSmuEcHw::NAME, "amd-smu-ec");
    assert_eq!(AmdSmuEcHw::KIND, DriverKind::Power);
    assert_eq!(MP1_SMN_C2PMSG_66, 0x03B1_0528);
    assert_eq!(MP1_SMN_C2PMSG_82, 0x03B1_05A4);
    assert_eq!(MP1_SMN_C2PMSG_90, 0x03B1_0598);
    assert_eq!(MSR_AMD_CPPC_REQ, 0xC001_02B3);
    assert_eq!(EC_SC_OBF, 0x01);
    assert_eq!(EC_SC_IBF, 0x02);

    // Verify MSR_AMD_CPPC_REQ bitfield encode/decode
    let cppc = encode_amd_cppc_req(48, 255, 0, 32);
    assert_eq!(decode_amd_cppc_req(cppc), (48, 255, 0, 32));

    let mut mmio_buf = vec![0u64; 16]; // 128 bytes
    let base = mmio_buf.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);

    let mut dev = open_amd_smu_ec(Some(base));
    assert!(dev.hw.is_mmio_attached());

    // UltraSaver -> 45W cTDP (45_000 mW STAPM/SLOW) + efficiency EPP
    dev.set_power_mode(SystemPowerMode::UltraSaver).unwrap();
    assert_eq!(dev.hw.active_ctdp_watts(), 45);
    assert_eq!(decode_amd_cppc_req(dev.hw.last_cppc_req()).3, 240);
    assert_eq!(dev.hw.smu_log()[0].opcode, SMU_MSG_SET_STAPM_LIMIT);
    assert_eq!(dev.hw.smu_log()[0].param, 45_000);
    assert_eq!(dev.hw.smu_log()[1].opcode, SMU_MSG_SET_FAST_LIMIT);
    assert_eq!(dev.hw.smu_log()[2].opcode, SMU_MSG_SET_SLOW_LIMIT);
    assert_eq!(dev.hw.smu_log()[2].param, 45_000);

    // Turbo -> 120W cTDP (120_000 mW STAPM/SLOW, 135_000 mW FAST) + EPP=0
    dev.set_power_mode(SystemPowerMode::Turbo).unwrap();
    assert_eq!(dev.hw.active_ctdp_watts(), 120);
    assert_eq!(decode_amd_cppc_req(dev.hw.last_cppc_req()), (128, 255, 0, 0));
    assert_eq!(mmio.read32(SMU_BAR_MSG_OFF), SMU_MSG_SET_SLOW_LIMIT);
    assert_eq!(mmio.read32(SMU_BAR_PARAM_OFF), 120_000);

    // ACPI EC write framing for fan duty, charger limit, and 12-bit backlight
    dev.hw.set_thermal_zone_temp(0, 780).unwrap();
    let (_, duty, rpm) = dev.poll_thermal_and_fan().unwrap();
    assert_eq!(duty, 80);
    assert!(rpm > 4000);
    assert_eq!(mmio.read8(EC_MMIO_SC_OFF), EC_CMD_WRITE);
    assert_eq!(mmio.read8(EC_MMIO_DATA_OFF), 80);

    dev.apply_jeita_charger_control().unwrap();
    dev.set_backlight(0x0ABC).unwrap();
    let ec = dev.hw.ec_log();
    assert!(ec.iter().any(|t| t.cmd == EC_CMD_WRITE && t.addr == EC_ADDR_FAN_DUTY && t.data == 80));
    assert!(ec.iter().any(|t| t.cmd == EC_CMD_WRITE && t.addr == EC_ADDR_CHARGE_LIMIT_W && t.data == 140));
    assert!(ec.iter().any(|t| t.cmd == EC_CMD_WRITE && t.addr == EC_ADDR_CHARGE_ENABLE && t.data == 1));
    assert!(ec.iter().any(|t| t.cmd == EC_CMD_WRITE && t.addr == EC_ADDR_BACKLIGHT_LO && t.data == 0xBC));
    assert!(ec.iter().any(|t| t.cmd == EC_CMD_WRITE && t.addr == EC_ADDR_BACKLIGHT_HI && t.data == 0x0A));

    // ACPI EC read framing check
    let _ = dev.hw.ec_read(EC_ADDR_FAN_DUTY);
    assert_eq!(dev.hw.ec_log().last().unwrap().cmd, EC_CMD_READ);
}

#[test]
fn apple_smc_real_fourcc_rtkit_mailbox_framing_and_mmio() {
    use drv_power_universal::devices::apple_smc::{
        AppleSmcHw, SMC_CMD_READ_KEY, SMC_CMD_WRITE_KEY, SMC_KEY_B0AC, SMC_KEY_B0AV, SMC_KEY_BRSC,
        SMC_KEY_CH0B, SMC_KEY_F0AC, SMC_KEY_F0TG, SMC_KEY_F1TG, SMC_KEY_LKSB, SMC_KEY_TC0P,
        SMC_RTKIT_EP, decode_smc_cmd, decode_smc_key, open_apple_smc,
    };
    use kernel_driver_kit::rtkit_crtp::{A2I_SEND0, A2I_SEND1};

    assert_eq!(AppleSmcHw::NAME, "apple-smc");
    assert_eq!(AppleSmcHw::KIND, DriverKind::Power);

    let mut mbox_mmio = vec![0u64; 0x120]; // 0x900 bytes covering A2I_SEND0/1 (0x800..0x80C)
    let base = mbox_mmio.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);

    let mut dev = open_apple_smc(Some(base));
    assert!(dev.hw.is_mmio_attached());

    // Poll battery -> READ B0AV, B0AC, BRSC; then apply charger control -> WRITE CH0B
    dev.apply_jeita_charger_control().unwrap();
    // Poll thermal -> READ TC0P, F0Ac; then dual-fan update -> WRITE F0Tg, F1Tg
    dev.hw.set_thermal_zone_temp(0, 820).unwrap();
    let (_, duty, rpm0) = dev.poll_thermal_and_fan().unwrap();
    assert_eq!(duty, 70);
    assert!(rpm0 > 4000);
    assert!(dev.hw.fan1_rpm() > rpm0);

    // Backlight -> WRITE LKSB
    dev.set_backlight(3500).unwrap();

    // Verify real ASC/AKF A2I_SEND0 & A2I_SEND1 MMIO registers received the final LKSB write
    assert_eq!(mmio.read32(A2I_SEND1), SMC_RTKIT_EP as u32);
    let last_msg0 = mmio.read64_lo_hi(A2I_SEND0);
    assert_eq!(((last_msg0 >> 32) as u32).to_be_bytes(), SMC_KEY_LKSB);
    assert_eq!((last_msg0 & 0xFF) as u8, SMC_CMD_WRITE_KEY);

    // Verify full FourCC command sequence on RTKit mailbox endpoint 0x20
    let tx = dev.hw.mailbox().tx_history();
    assert_eq!(tx.len(), 9);
    assert!(tx.iter().all(|m| m.endpoint() == SMC_RTKIT_EP));
    assert_eq!((decode_smc_cmd(tx[0]), decode_smc_key(tx[0])), (SMC_CMD_READ_KEY, SMC_KEY_B0AV));
    assert_eq!((decode_smc_cmd(tx[1]), decode_smc_key(tx[1])), (SMC_CMD_READ_KEY, SMC_KEY_B0AC));
    assert_eq!((decode_smc_cmd(tx[2]), decode_smc_key(tx[2])), (SMC_CMD_READ_KEY, SMC_KEY_BRSC));
    assert_eq!((decode_smc_cmd(tx[3]), decode_smc_key(tx[3])), (SMC_CMD_WRITE_KEY, SMC_KEY_CH0B));
    assert_eq!((decode_smc_cmd(tx[4]), decode_smc_key(tx[4])), (SMC_CMD_READ_KEY, SMC_KEY_TC0P));
    assert_eq!((decode_smc_cmd(tx[5]), decode_smc_key(tx[5])), (SMC_CMD_READ_KEY, SMC_KEY_F0AC));
    assert_eq!((decode_smc_cmd(tx[6]), decode_smc_key(tx[6])), (SMC_CMD_WRITE_KEY, SMC_KEY_F0TG));
    assert_eq!((decode_smc_cmd(tx[7]), decode_smc_key(tx[7])), (SMC_CMD_WRITE_KEY, SMC_KEY_F1TG));
    assert_eq!((decode_smc_cmd(tx[8]), decode_smc_key(tx[8])), (SMC_CMD_WRITE_KEY, SMC_KEY_LKSB));
}

#[test]
fn qcom_pmic_real_glink_header_charger_haptics_and_mipi_dcs_wrdisbv() {
    use drv_power_universal::devices::qcom_pmic::{
        BATTMGR_OP_BAT_STATUS, BATTMGR_OP_CHG_CTRL_LIMIT, MIPI_DCS_FIFO_OFF,
        MIPI_DCS_SET_DISPLAY_BRIGHTNESS, PMIC_GLINK_DOORBELL_OFF, PMIC_GLINK_HDR_OPCODE_OFF,
        PMIC_GLINK_HDR_OWNER_OFF, PMIC_GLINK_HDR_TYPE_OFF, PMIC_GLINK_MSG_TYPE_REQ_RESP,
        PMIC_GLINK_OWNER_ALTMODE, PMIC_GLINK_OWNER_BATTMGR, PMIC_GLINK_OWNER_UCSI,
        PMIC_GLINK_PAYLOAD0_OFF, PmicGlinkHdr, QPNP_HAP_EN_BIT, QPNP_HAP_PLAY_BIT,
        QPNP_HAP_REG_EN_CTL, QPNP_HAP_REG_PLAY_PATTERN, QPNP_HAP_REG_PLAY_TRIG,
        QPNP_HAP_REG_VMAX_CFG, QcomPmicPowerHw, QcomPmicVariant, encode_mipi_dcs_wrdisbv_12bit,
        open_qcom_pmic,
    };

    assert_eq!(core::mem::size_of::<PmicGlinkHdr>(), 12);
    assert_eq!(PMIC_GLINK_OWNER_BATTMGR, 32778);
    assert_eq!(PMIC_GLINK_OWNER_UCSI, 32779);
    assert_eq!(PMIC_GLINK_OWNER_ALTMODE, 32780);
    assert_eq!(QcomPmicPowerHw::NAME, "qcom-pmic");
    assert_eq!(QcomPmicPowerHw::KIND, DriverKind::Power);

    // Verify MIPI DCS 0x51 WRDISBV 12-bit brightness encoder
    assert_eq!(encode_mipi_dcs_wrdisbv_12bit(0x0ABC), [0x51, 0x0A, 0xBC]);
    assert_eq!(encode_mipi_dcs_wrdisbv_12bit(9999), [0x51, 0x0F, 0xFF]);

    // SM8750 Galaxy S25 Ultra (45W SFC 2.0 + Qi2 + QPNP LRA + MIPI DCS)
    let mut mmio_buf = vec![0u64; 32]; // 256 bytes
    let base = mmio_buf.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(base);

    let mut s25 = open_qcom_pmic(QcomPmicVariant::Sm8750S25Ultra, Some(base));
    let policy = s25.apply_jeita_charger_control().unwrap();
    assert_eq!(policy.effective_watts, 45);
    assert_eq!(s25.hw.active_charge_limit_ma(), 5000);
    assert_eq!(mmio.read32(PMIC_GLINK_HDR_OWNER_OFF), PMIC_GLINK_OWNER_BATTMGR);
    assert_eq!(mmio.read32(PMIC_GLINK_HDR_TYPE_OFF), PMIC_GLINK_MSG_TYPE_REQ_RESP);
    assert_eq!(mmio.read32(PMIC_GLINK_HDR_OPCODE_OFF), BATTMGR_OP_CHG_CTRL_LIMIT);
    assert_eq!(mmio.read32(PMIC_GLINK_PAYLOAD0_OFF), 5000);
    assert_eq!(mmio.read32(PMIC_GLINK_DOORBELL_OFF), 1);

    // Verify GLink packet log includes BAT_STATUS and CHG_CTRL_LIMIT
    assert_eq!(s25.hw.glink_log()[0].hdr.opcode, BATTMGR_OP_BAT_STATUS);
    assert_eq!(s25.hw.glink_log()[1].hdr.opcode, BATTMGR_OP_CHG_CTRL_LIMIT);

    // QPNP LRA Haptics writes exact SPMI/MMIO register bytes
    s25.trigger_haptics(HapticEffect::DoubleClick, 100).unwrap();
    assert_eq!(mmio.read8(QPNP_HAP_REG_EN_CTL), QPNP_HAP_EN_BIT);
    assert_eq!(mmio.read8(QPNP_HAP_REG_VMAX_CFG), 0x3F);
    assert_eq!(mmio.read8(QPNP_HAP_REG_PLAY_PATTERN), 0x03);
    assert_eq!(mmio.read8(QPNP_HAP_REG_PLAY_TRIG), QPNP_HAP_PLAY_BIT);

    // MIPI DCS 0x51 WRDISBV 12-bit OLED backlight
    assert_eq!(s25.set_backlight(0x09C4).unwrap(), 0x09C4);
    assert_eq!(s25.hw.last_dcs_wrdisbv(), [MIPI_DCS_SET_DISPLAY_BRIGHTNESS, 0x09, 0xC4]);
    assert_eq!(mmio.read32(MIPI_DCS_FIFO_OFF), 0x00C4_0951);

    // SM7635 Motorola Edge 70 Fusion (68W TurboPower, no Qi2)
    let mut moto = open_qcom_pmic(QcomPmicVariant::Sm7635Edge70Fusion, None);
    let opt = moto.apply_jeita_charger_control().unwrap();
    assert_eq!(opt.effective_watts, 68);
    assert_eq!(moto.hw.active_charge_limit_ma(), 6181);
    assert_eq!(moto.hw.set_qi2_wireless_watts(15), Err(HalError::Unsupported));
}

#[test]
fn tegra_switch_pmic_max17050_bq24193_max77620_and_pwm_fan_curves() {
    use drv_power_universal::devices::tegra_switch_pmic::{
        BQ24193_I2C_ADDR, BQ24193_REG_CHG_CURR_CTRL, BQ24193_REG_CHG_VOLT,
        BQ24193_REG_IN_SRC_CTRL, BQ24193_REG_PWR_ON_CFG, BQ24193_REG_SYS_STATUS,
        BQ24193_REG_TERM_PRECHG, MAX17050_I2C_ADDR, MAX17050_REG_CURRENT, MAX17050_REG_FULL_CAP,
        MAX17050_REG_REP_SOC, MAX17050_REG_STATUS, MAX17050_REG_TEMP, MAX17050_REG_VCELL,
        MAX77620_I2C_ADDR, MAX77620_REG_SD0, MAX77620_REG_SD1, PWM_ENABLE,
        SWITCH_DOCKED_FAN_CURVE, SWITCH_DOCKED_MAX_WATTS, SWITCH_HANDHELD_MAX_WATTS,
        SwitchDockMode, TEGRA_PWM_BACKLIGHT_CSR, TEGRA_PWM_FAN_CSR, TegraSwitchPmicHw,
        max17050_decode_current_ma, max17050_decode_soc_pct, max17050_decode_temp_decideg_c,
        max17050_decode_vcell_mv, max17050_encode_vcell_mv, open_tegra_switch_pmic,
    };

    assert_eq!(TegraSwitchPmicHw::NAME, "tegra-switch-pmic");
    assert_eq!(TegraSwitchPmicHw::KIND, DriverKind::Power);
    assert_eq!(MAX17050_I2C_ADDR, 0x36);
    assert_eq!(MAX17050_REG_STATUS, 0x00);
    assert_eq!(MAX17050_REG_REP_SOC, 0x06);
    assert_eq!(MAX17050_REG_TEMP, 0x08);
    assert_eq!(MAX17050_REG_VCELL, 0x09);
    assert_eq!(MAX17050_REG_CURRENT, 0x0A);
    assert_eq!(MAX17050_REG_FULL_CAP, 0x10);
    assert_eq!(BQ24193_I2C_ADDR, 0x6B);
    assert_eq!(BQ24193_REG_IN_SRC_CTRL, 0x00);
    assert_eq!(BQ24193_REG_PWR_ON_CFG, 0x01);
    assert_eq!(BQ24193_REG_CHG_CURR_CTRL, 0x02);
    assert_eq!(BQ24193_REG_TERM_PRECHG, 0x03);
    assert_eq!(BQ24193_REG_CHG_VOLT, 0x04);
    assert_eq!(BQ24193_REG_SYS_STATUS, 0x08);
    assert_eq!(MAX77620_I2C_ADDR, 0x3C);
    assert_eq!(TEGRA_PWM_FAN_CSR, 0x0000);
    assert_eq!(PWM_ENABLE, 1 << 31);

    // Verify MAX17050 conversion math
    assert_eq!(max17050_decode_vcell_mv(max17050_encode_vcell_mv(4120)), 4120);
    assert_eq!(max17050_decode_soc_pct(85u16 << 8), 85);
    assert_eq!(max17050_decode_temp_decideg_c(32i16 << 8), 320);
    assert_eq!(max17050_decode_current_ma(9600), 1500);

    let mut pwm_mmio = vec![0u32; 16];
    let pwm_base = pwm_mmio.as_mut_ptr() as u64;
    let mmio = kernel_driver_kit::mmio::MmioRegion::new(pwm_base);

    let mut sw = open_tegra_switch_pmic(Some(pwm_base));
    assert!(sw.hw.is_mmio_attached());
    assert_eq!(sw.hw.dock_mode(), SwitchDockMode::Handheld);
    assert_eq!(sw.hw.max17050_full_cap_mah(), 4310);

    // Handheld mode: capped at 5V/1.5A (8W) even though descriptor supports 39W PD docked
    let hh_policy = sw.apply_jeita_charger_control().unwrap();
    assert_eq!(hh_policy.zone, JeitaZone::Optimal);
    assert_eq!(sw.hw.active_charge_limit_watts(), SWITCH_HANDHELD_MAX_WATTS);
    assert_eq!(sw.hw.bq_in_src_ctrl() & 0x07, 0x05); // 1.5A IINLIM

    // Handheld fan curve at 48.0 C -> 25% duty, PWM_ENABLE written to TEGRA_PWM_FAN_CSR
    sw.hw.set_thermal_zone_temp(0, 480).unwrap();
    let (hottest_hh, duty_hh, rpm_hh) = sw.poll_thermal_and_fan().unwrap();
    assert_eq!(hottest_hh, 480);
    assert_eq!(duty_hh, 25);
    assert_eq!(rpm_hh, 1500);
    let fan_csr_hh = mmio.read32(TEGRA_PWM_FAN_CSR);
    assert_ne!(fan_csr_hh & PWM_ENABLE, 0);

    // Docked mode: USB-C PD 15V/2.6A (39W) + steeper docked fan curve
    sw.hw.set_dock_mode(SwitchDockMode::Docked).unwrap();
    sw.set_fan_curve(SWITCH_DOCKED_FAN_CURVE);
    let docked_policy = sw.apply_jeita_charger_control().unwrap();
    assert_eq!(docked_policy.effective_watts, SWITCH_DOCKED_MAX_WATTS);
    assert_eq!(sw.hw.active_charge_limit_watts(), SWITCH_DOCKED_MAX_WATTS);
    assert_eq!(sw.hw.bq_in_src_ctrl() & 0x07, 0x07); // 3.0A IINLIM covering 2.6A PD

    // Same 52.0 C SoC temp in Docked mode spins fan up to 50% (3000 RPM)
    sw.hw.set_thermal_zone_temp(0, 520).unwrap();
    let (_, duty_dock, rpm_dock) = sw.poll_thermal_and_fan().unwrap();
    assert_eq!(duty_dock, 50);
    assert_eq!(rpm_dock, 3000);
    assert_ne!(mmio.read32(TEGRA_PWM_FAN_CSR) & PWM_ENABLE, 0);

    // Backlight PWM + MAX77620 rails + I2C log verification
    assert_eq!(sw.set_backlight(2048).unwrap(), 2048);
    assert_ne!(mmio.read32(TEGRA_PWM_BACKLIGHT_CSR) & PWM_ENABLE, 0);
    sw.set_power_mode(SystemPowerMode::Performance).unwrap();
    let log = sw.hw.i2c_log();
    assert!(log.iter().any(|t| t.addr == MAX17050_I2C_ADDR && t.reg == MAX17050_REG_VCELL));
    assert!(log.iter().any(|t| t.addr == BQ24193_I2C_ADDR && t.reg == BQ24193_REG_IN_SRC_CTRL));
    assert!(log.iter().any(|t| t.addr == MAX77620_I2C_ADDR && t.reg == MAX77620_REG_SD0));
    assert!(log.iter().any(|t| t.addr == MAX77620_I2C_ADDR && t.reg == MAX77620_REG_SD1));

    // JEITA hot battery (> 48.0 C) cuts off BQ24193 charging
    sw.hw.set_max17050_regs(
        0,
        65u16 << 8,
        50i16 << 8, // 50.0 C
        max17050_encode_vcell_mv(4150),
        0,
        4310 * 2,
    );
    let hot = sw.apply_jeita_charger_control().unwrap();
    assert_eq!(hot.zone, JeitaZone::HotCutoff);
    assert!(!hot.charging_allowed);
    assert!(!sw.hw.charger_enabled());
}

fn make_dram_opp_entry(
    freq_khz: u32,
    vdd_core_mv: u16,
    clk_src_emc: u32,
    flags: u32,
) -> runtime_abi::DramOppEntry {
    let mut e = runtime_abi::DramOppEntry::zeroed();
    e.freq_khz = freq_khz;
    e.vdd_core_mv = vdd_core_mv;
    e.flags = flags;
    e.pll_divm = 2;
    e.pll_divn = (freq_khz / 19_200).max(1);
    e.pll_divp = 0;
    e.clk_src_emc = clk_src_emc;
    e.emc_rc = 0x28;
    e.emc_rfc = 0xA0;
    e.emc_refresh = 0x0600;
    e
}

#[test]
fn tegra_switch_multi_domain_dvfs_ordering_caps_and_untrained_emc_rejection() {
    use drv_power_universal::devices::tegra_switch_pmic::{
        CAR_CCLK_BURST_POLICY, CAR_CCLK_POLICY_PLLX, CAR_CLK_SOURCE_EMC, CAR_PLLG_BASE,
        CAR_PLLM_BASE, CAR_PLLMB_BASE, CAR_PLLX_BASE, EMC_RC, EMC_TIMING_CONTROL,
        EMC_TIMING_UPDATE, MAX77620_I2C_ADDR, MAX77620_REG_SD0, MAX77620_REG_SD1,
        MAX77621_I2C_ADDR, MAX77621_REG_VOUT, SwitchDockMode, SwitchDvfsStep,
        max77620_encode_sd_mv, max77621_encode_vout_mv, open_tegra_switch_pmic,
    };
    use kernel_driver_kit::power_crtp::ClockDomain;
    use runtime_abi::{
        DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_DOCKED_ONLY, DRAM_OPP_FLAG_TRAINED,
        DRAM_STEP_KHZ_133MHZ, DramOppTable, DramPlatformKind,
    };

    // Mock CAR (0x700 bytes) & EMC (0x100 bytes) MMIO buffers
    let mut car_buf = vec![0u32; 0x200];
    let mut emc_buf = vec![0u32; 0x80];
    let car_base = car_buf.as_mut_ptr() as u64;
    let emc_base = emc_buf.as_mut_ptr() as u64;
    let car_mmio = kernel_driver_kit::mmio::MmioRegion::new(car_base);
    let emc_mmio = kernel_driver_kit::mmio::MmioRegion::new(emc_base);

    let mut sw = open_tegra_switch_pmic(None);
    sw.hw.attach_dvfs_mmio(Some(car_base), Some(emc_base));

    // 1. CPU ramp-up (1_020_000 -> 1_581_000 kHz in Handheld; 1_785_000 must be capped!)
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::Cpu, 1_785_000).unwrap(), 1_581_000);
    assert_eq!(sw.hw.cpu_freq_khz(), 1_581_000);
    assert_eq!(sw.hw.max77621_vout(), max77621_encode_vout_mv(1_100));
    assert_eq!(car_mmio.read32(CAR_CCLK_BURST_POLICY), CAR_CCLK_POLICY_PLLX);
    assert_eq!(car_mmio.read32(CAR_PLLX_BASE), sw.hw.last_pllx_base());
    // Voltage MUST precede PLL write on ramp-up
    let log = sw.hw.dvfs_log();
    assert_eq!(log.len(), 2);
    assert_eq!(
        log[0],
        SwitchDvfsStep::Voltage {
            addr: MAX77621_I2C_ADDR,
            reg: MAX77621_REG_VOUT,
            mv: 1_100,
        }
    );
    assert!(matches!(log[1], SwitchDvfsStep::CpuPll { freq_khz: 1_581_000, .. }));
    assert!(sw
        .hw
        .i2c_log()
        .iter()
        .any(|t| t.is_write && t.addr == MAX77621_I2C_ADDR && t.reg == MAX77621_REG_VOUT));

    // CPU ramp-down (1_581_000 -> 306_000 kHz): Frequency MUST precede Voltage
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::Cpu, 306_000).unwrap(), 306_000);
    let log = sw.hw.dvfs_log();
    assert_eq!(log.len(), 2);
    assert!(matches!(log[0], SwitchDvfsStep::CpuPll { freq_khz: 306_000, .. }));
    assert_eq!(
        log[1],
        SwitchDvfsStep::Voltage {
            addr: MAX77621_I2C_ADDR,
            reg: MAX77621_REG_VOUT,
            mv: 825,
        }
    );

    // Turbo or Docked unlocks 1_785_000 kHz CPU boost
    sw.set_power_mode(SystemPowerMode::Turbo).unwrap();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::Cpu, 1_785_000).unwrap(), 1_785_000);

    // 2. GPU DVFS: Handheld caps at 384_000 kHz; voltage before freq on ramp-up
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::Gpu, 768_000).unwrap(), 384_000);
    let glog = sw.hw.dvfs_log();
    assert_eq!(glog.len(), 2);
    assert_eq!(
        glog[0],
        SwitchDvfsStep::Voltage {
            addr: MAX77620_I2C_ADDR,
            reg: MAX77620_REG_SD1,
            mv: 925,
        }
    );
    assert!(matches!(glog[1], SwitchDvfsStep::GpuPll { freq_khz: 384_000, .. }));
    assert_eq!(car_mmio.read32(CAR_PLLG_BASE), sw.hw.last_pllg_base());

    // GPU ramp-down: freq before voltage
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::Gpu, 76_800).unwrap(), 76_800);
    let glog = sw.hw.dvfs_log();
    assert!(matches!(glog[0], SwitchDvfsStep::GpuPll { freq_khz: 76_800, .. }));
    assert_eq!(
        glog[1],
        SwitchDvfsStep::Voltage {
            addr: MAX77620_I2C_ADDR,
            reg: MAX77620_REG_SD1,
            mv: 725,
        }
    );

    // 3. DRAM/EMC DVFS: refuse before table load & reject invalid CRC table
    let mut bad_tbl = DramOppTable::new(DramPlatformKind::Tegra210Erista, 0, 4096, DRAM_STEP_KHZ_133MHZ);
    bad_tbl.push_opp(make_dram_opp_entry(204_000, 1050, 0x8000_0002, DRAM_OPP_FLAG_TRAINED));
    // Not sealed -> invalid CRC
    sw.load_dram_opp_table(&bad_tbl);
    assert!(!sw.hw.has_dram_opp_table());
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::DramEmc, 1_331_200).unwrap(), 204_000);

    // Untrained-only table (valid CRC, flags = 0) -> strictly refused, zero EMC writes!
    let mut untrained = DramOppTable::new(DramPlatformKind::Tegra210Erista, 0, 4096, DRAM_STEP_KHZ_133MHZ);
    untrained.push_opp(make_dram_opp_entry(1_331_200, 1125, 0xDEAD_BEEF, 0));
    untrained.seal();
    sw.load_dram_opp_table(&untrained);
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::DramEmc, 1_331_200).unwrap(), 204_000);
    assert!(sw.hw.dvfs_log().is_empty());
    assert_eq!(car_mmio.read32(CAR_CLK_SOURCE_EMC), 0);

    // Valid trained table with 204 MHz (active), 1331.2 MHz (trained), 1600 MHz (docked-only),
    // and an untrained 1866 MHz entry (must be ignored!)
    let mut tbl = DramOppTable::new(DramPlatformKind::Tegra210Erista, 0, 4096, DRAM_STEP_KHZ_133MHZ);
    tbl.push_opp(make_dram_opp_entry(
        204_000,
        1050,
        0x8000_0006,
        DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_BOOT_ACTIVE,
    ));
    tbl.push_opp(make_dram_opp_entry(1_331_200, 1125, 0x8000_0002, DRAM_OPP_FLAG_TRAINED));
    tbl.push_opp(make_dram_opp_entry(
        1_600_000,
        1150,
        0x8000_0000,
        DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_DOCKED_ONLY,
    ));
    tbl.push_opp(make_dram_opp_entry(1_866_000, 1175, 0xBAD0_0000, 0)); // UNTRAINED!
    tbl.active_opp_idx = 0;
    tbl.seal();
    sw.load_dram_opp_table(&tbl);

    // In Handheld mode, requesting 1_600_000 caps to 1_331_200 (docked-only excluded)
    // and voltage-before-frequency writes MAX77620 SD0 before EMC shadow handoff.
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::DramEmc, 1_600_000).unwrap(), 1_331_200);
    let elog = sw.hw.dvfs_log();
    assert_eq!(elog.len(), 2);
    assert_eq!(
        elog[0],
        SwitchDvfsStep::Voltage {
            addr: MAX77620_I2C_ADDR,
            reg: MAX77620_REG_SD0,
            mv: 1125,
        }
    );
    assert_eq!(
        elog[1],
        SwitchDvfsStep::EmcSwitch {
            freq_khz: 1_331_200,
            clk_src_emc: 0x8000_0002,
            use_pllmb: true,
        }
    );
    assert_eq!(sw.hw.max77620_rails().0, max77620_encode_sd_mv(1125));
    assert_ne!(car_mmio.read32(CAR_PLLMB_BASE), 0);
    assert_eq!(car_mmio.read32(CAR_CLK_SOURCE_EMC), 0x8000_0002);
    assert_eq!(emc_mmio.read32(EMC_RC), 0x28);
    assert_eq!(emc_mmio.read32(EMC_TIMING_CONTROL), EMC_TIMING_UPDATE);

    // Switch to Docked mode -> unlocks 768 MHz GPU and 1600 MHz EMC (ping-pong back to PLL_M),
    // while still refusing the untrained 1866 MHz entry!
    sw.hw.set_dock_mode(SwitchDockMode::Docked).unwrap();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::Gpu, 768_000).unwrap(), 768_000);
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::DramEmc, 1_866_000).unwrap(), 1_600_000);
    assert_ne!(car_mmio.read32(CAR_PLLM_BASE), 0);
    assert_eq!(car_mmio.read32(CAR_CLK_SOURCE_EMC), 0x8000_0000);

    // EMC ramp-down: EMC switch precedes SD0 voltage drop
    sw.hw.clear_dvfs_log();
    assert_eq!(sw.set_domain_freq_khz(ClockDomain::DramEmc, 204_000).unwrap(), 204_000);
    let elog = sw.hw.dvfs_log();
    assert!(matches!(elog[0], SwitchDvfsStep::EmcSwitch { freq_khz: 204_000, .. }));
    assert_eq!(
        elog[1],
        SwitchDvfsStep::Voltage {
            addr: MAX77620_I2C_ADDR,
            reg: MAX77620_REG_SD0,
            mv: 1050,
        }
    );
}

#[test]
fn amd_apple_and_qcom_multi_domain_dvfs_and_dram_opp_tables() {
    use drv_power_universal::devices::amd_smu_ec::{
        SMU_MSG_SET_CPPC_PERF_TARGET, SMU_MSG_SET_HARD_MIN_FCLK_BY_FREQ,
        SMU_MSG_SET_SOFT_MAX_GFXCLK, decode_amd_cppc_req, open_amd_smu_ec,
    };
    use drv_power_universal::devices::apple_smc::{
        SMC_KEY_CPUP, SMC_KEY_GPUP, SMC_KEY_MCCD, decode_smc_key, open_apple_smc,
    };
    use drv_power_universal::devices::qcom_pmic::{
        PMIC_GLINK_OWNER_RPMH_DVFS, QCOM_DVFS_OP_ADRENO_GMU, QCOM_DVFS_OP_EPSS_CPU,
        QCOM_DVFS_OP_RPMH_BCM_DDR, QcomPmicVariant, open_qcom_pmic,
    };
    use kernel_driver_kit::power_crtp::ClockDomain;
    use runtime_abi::{DRAM_OPP_FLAG_FIRMWARE_OWNED, DramOppTable, DramPlatformKind};

    // Shared firmware-owned DRAM OPP table
    let mut fw_tbl = DramOppTable::new(DramPlatformKind::AmdSmuUefi, 0, 65536, 400_000);
    fw_tbl.push_opp(make_dram_opp_entry(1_600_000, 1050, 0, DRAM_OPP_FLAG_FIRMWARE_OWNED));
    fw_tbl.push_opp(make_dram_opp_entry(3_200_000, 1100, 0, DRAM_OPP_FLAG_FIRMWARE_OWNED));
    fw_tbl.push_opp(make_dram_opp_entry(4_000_000, 1125, 0, DRAM_OPP_FLAG_FIRMWARE_OWNED));
    fw_tbl.active_opp_idx = 0;
    fw_tbl.seal();

    // 1. AMD Strix Halo SMU/CPPC
    let mut amd = open_amd_smu_ec(None);
    amd.load_dram_opp_table(&fw_tbl);
    assert_eq!(amd.set_domain_freq_khz(ClockDomain::Cpu, 4_800_000).unwrap(), 4_800_000);
    assert!(decode_amd_cppc_req(amd.hw.last_cppc_req()).2 >= 200);
    assert_eq!(amd.set_domain_freq_khz(ClockDomain::DramEmc, 3_000_000).unwrap(), 3_200_000);
    assert_eq!(amd.set_domain_freq_khz(ClockDomain::Gpu, 2_600_000).unwrap(), 2_600_000);
    let smu = amd.hw.smu_log();
    assert_eq!(smu[0].opcode, SMU_MSG_SET_CPPC_PERF_TARGET);
    assert_eq!(smu[0].param, 4800);
    assert_eq!(smu[1].opcode, SMU_MSG_SET_HARD_MIN_FCLK_BY_FREQ);
    assert_eq!(smu[1].param, 3200);
    assert_eq!(smu[2].opcode, SMU_MSG_SET_SOFT_MAX_GFXCLK);
    assert_eq!(smu[2].param, 2600);

    // 2. Apple Silicon SMC/PMGR
    let mut apple = open_apple_smc(None);
    apple.load_dram_opp_table(&fw_tbl);
    assert_eq!(apple.set_domain_freq_khz(ClockDomain::Cpu, 4_200_000).unwrap(), 4_200_000);
    assert_eq!(apple.set_domain_freq_khz(ClockDomain::DramEmc, 3_600_000).unwrap(), 4_000_000);
    assert_eq!(apple.set_domain_freq_khz(ClockDomain::Gpu, 1_500_000).unwrap(), 1_500_000);
    let tx = apple.hw.mailbox().tx_history();
    assert_eq!(tx.len(), 3);
    assert_eq!(decode_smc_key(tx[0]), SMC_KEY_CPUP);
    assert_eq!(decode_smc_key(tx[1]), SMC_KEY_MCCD);
    assert_eq!(decode_smc_key(tx[2]), SMC_KEY_GPUP);

    // 3. Qualcomm SM8750 & SM7635 (EPSS CPU, RPMh BCM DDR, Adreno GMU GPU)
    let mut s25 = open_qcom_pmic(QcomPmicVariant::Sm8750S25Ultra, None);
    s25.load_dram_opp_table(&fw_tbl);
    assert_eq!(s25.set_domain_freq_khz(ClockDomain::Cpu, 4_320_000).unwrap(), 4_320_000);
    assert_eq!(s25.set_domain_freq_khz(ClockDomain::DramEmc, 2_000_000).unwrap(), 3_200_000);
    assert_eq!(s25.set_domain_freq_khz(ClockDomain::Gpu, 1_100_000).unwrap(), 1_100_000);
    let gl = s25.hw.glink_log();
    assert_eq!(gl[0].hdr.owner, PMIC_GLINK_OWNER_RPMH_DVFS);
    assert_eq!(gl[0].hdr.opcode, QCOM_DVFS_OP_EPSS_CPU);
    assert_eq!(gl[1].hdr.opcode, QCOM_DVFS_OP_RPMH_BCM_DDR);
    assert_eq!(gl[1].arg0, 3_200_000);
    assert_eq!(gl[2].hdr.opcode, QCOM_DVFS_OP_ADRENO_GMU);

    let mut moto = open_qcom_pmic(QcomPmicVariant::Sm7635Edge70Fusion, None);
    // Clamped to SM7635 max (2.5 GHz CPU, 940 MHz Adreno 810 GPU)
    assert_eq!(moto.set_domain_freq_khz(ClockDomain::Cpu, 4_000_000).unwrap(), 2_500_000);
    assert_eq!(moto.set_domain_freq_khz(ClockDomain::Gpu, 1_200_000).unwrap(), 940_000);
}
