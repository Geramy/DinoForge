use drv_qcom_pmic::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

#[test]
fn pmic_glink_battmgr_ucsi_altmode_decoding_and_68w_turbopower() {
    let mut pmic_mem = vec![0u32; 0x200];
    let base = pmic_mem.as_mut_ptr() as u64;
    let regs = MmioRegion::new(base);
    let mut engine = new_sm7635_pmic_engine(Some(base), None);

    assert_eq!(QcomPmicHw::NAME, "qcom-pmic-glink-sm7635");
    assert_eq!(QcomPmicHw::KIND, DriverKind::Bus);

    // 1. Decode BATTMGR packet: 54% SoC, 4050 mV, +5800 mA, 32.5 C
    let batt_in = BatteryStatus {
        soc_pct: 54,
        voltage_mv: 4050,
        current_ma: 5800,
        temp_deci_c: 325,
        state: ChargingState::Charging,
    };
    let mut batt_wire = [0u8; 32];
    let n = batt_in.encode_glink_resp(&mut batt_wire).expect("encode batt");
    let msg = engine.handle_glink_rx(&batt_wire[..n]).expect("rx batt");
    assert_eq!(msg, PmicGlinkMessage::Battery(batt_in));
    assert_eq!(engine.battery(), batt_in);

    // 2. Decode UCSI packet: Motorola 68W PPS charger (11V @ 6.2A Sink)
    let pd_68w = UsbCPdStatus {
        connected: true,
        power_role: UsbCPowerRole::Sink,
        data_role: UsbCDataRole::Ufp,
        voltage_mv: TURBOPOWER_PPS_VOLTAGE_MV,
        current_ma: TURBOPOWER_MAX_CURRENT_MA,
        pps_active: true,
    };
    let mut ucsi_wire = [0u8; 24];
    let un = pd_68w.encode_glink_msg(&mut ucsi_wire).expect("encode ucsi");
    let umsg = engine.handle_glink_rx(&ucsi_wire[..un]).expect("rx ucsi");
    assert_eq!(umsg, PmicGlinkMessage::Ucsi(pd_68w));

    let tp = engine.turbopower();
    assert_eq!(tp.tier, FastChargeTier::TurboPower68W);
    assert_eq!(tp.effective_current_ma, 6200);
    assert!(tp.charge_pump_active);
    assert!(!tp.thermal_throttled);
    assert_eq!(regs.read32(PMIC_CHARGER_ICL_MA), 6200);
    assert_eq!(regs.read32(PMIC_CHARGER_CP_CTRL), 1);

    // 3. Decode ALTMODE DisplayPort 4-lane over USB-C + verify PAN ACK sent
    let dp_alt = UsbCAltModeStatus {
        svid: USB_SVID_DISPLAYPORT,
        mode: AltModeKind::DisplayPort4Lane,
        orientation: CableOrientation::Flipped,
        hpd_state: true,
        hpd_irq: false,
    };
    let mut alt_wire = [0u8; 20];
    let an = dp_alt.encode_glink_msg(&mut alt_wire).expect("encode altmode");
    let amsg = engine.handle_glink_rx(&alt_wire[..an]).expect("rx altmode");
    assert_eq!(amsg, PmicGlinkMessage::AltMode(dp_alt));
    assert_eq!(engine.alt_mode().svid, USB_SVID_DISPLAYPORT);
    assert_eq!(engine.alt_mode().mode, AltModeKind::DisplayPort4Lane);
    assert_eq!(regs.read32(PMIC_GLINK_TX_OWNER), PMIC_GLINK_OWNER_ALTMODE);
    assert_eq!(regs.read32(PMIC_GLINK_TX_OPCODE), ALTMODE_PAN_ACK);
}

#[test]
fn turbopower_thermal_throttling_curve_and_user_limit() {
    let mut engine = new_sm7635_pmic_engine(None, None);
    let pd_68w = UsbCPdStatus {
        connected: true,
        power_role: UsbCPowerRole::Sink,
        data_role: UsbCDataRole::Ufp,
        voltage_mv: 11_000,
        current_ma: 6200,
        pps_active: true,
    };
    let mut wire = [0u8; 24];
    pd_68w.encode_glink_msg(&mut wire).unwrap();
    engine.handle_glink_rx(&wire).unwrap();

    // Warm (40.5 C -> 4500 mA throttle)
    let mut bwire = [0u8; 32];
    let warm = BatteryStatus {
        soc_pct: 60,
        voltage_mv: 4180,
        current_ma: 4500,
        temp_deci_c: 405,
        state: ChargingState::ThermalThrottled,
    };
    warm.encode_glink_resp(&mut bwire).unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(engine.turbopower().effective_current_ma, 4500);
    assert!(engine.turbopower().thermal_throttled);
    assert_eq!(engine.turbopower().tier, FastChargeTier::TurboPower30W);

    // Hot (46.5 C -> 1000 mA throttle, charge pump off)
    let hot = BatteryStatus {
        temp_deci_c: 465,
        ..warm
    };
    hot.encode_glink_resp(&mut bwire).unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(engine.turbopower().effective_current_ma, 1000);
    assert!(!engine.turbopower().charge_pump_active);

    // Over-temperature JEITA cutoff (49.0 C -> 0 mA)
    let overtemp = BatteryStatus {
        temp_deci_c: 490,
        ..warm
    };
    overtemp.encode_glink_resp(&mut bwire).unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(engine.turbopower().effective_current_ma, 0);
    assert_eq!(engine.turbopower().tier, FastChargeTier::None);

    // Return to cool-normal (30.0 C) and apply explicit user cap (2000 mA)
    let normal = BatteryStatus {
        temp_deci_c: 300,
        ..warm
    };
    normal.encode_glink_resp(&mut bwire).unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    let capped = engine.set_charge_current_limit_ma(2000).expect("set cap");
    assert_eq!(capped.effective_current_ma, 2000);
    assert!(!capped.thermal_throttled);
}

#[test]
fn lra_haptics_patterns_and_oled_12bit_brightness_control() {
    let mut pmic_mem = vec![0u32; 0x200];
    let base = pmic_mem.as_mut_ptr() as u64;
    let regs = MmioRegion::new(base);
    let mut engine = new_sm7635_pmic_engine(Some(base), None);

    for pat in [
        HapticPattern::Tap,
        HapticPattern::Click,
        HapticPattern::DoubleClick,
        HapticPattern::Ring,
        HapticPattern::Error,
    ] {
        let w = engine.trigger_haptic(pat).expect("trigger haptic");
        assert_eq!(regs.read32(PMIC_HAP_VMAX_CFG), w.vmax_mv as u32);
        assert_eq!(regs.read32(PMIC_HAP_PLAY_DURATION), w.duration_ms as u32);
        assert_eq!(regs.read32(PMIC_HAP_PLAY_PULSES), w.pulses as u32);
        assert_eq!(regs.read32(PMIC_HAP_PLAY), 1);
    }

    // OLED 12-bit brightness (0..=4095)
    let low = engine.set_brightness(512).expect("set 512");
    assert!(!low.hbm_active);
    assert_eq!(low.dcs_wrdisbv, [0x51, 0x02, 0x00]);
    assert_eq!(regs.read32(PMIC_OLED_DBV_CTRL), 512);

    let hbm = engine.set_brightness(4095).expect("set 4095");
    assert!(hbm.hbm_active);
    assert_eq!(hbm.dcs_wrdisbv, [0x51, 0x0F, 0xFF]);
    assert_eq!(regs.read32(PMIC_OLED_DBV_CTRL), 4095 | (1 << 16));

    // Out-of-range brightness (> 4095) rejected cleanly
    assert_eq!(engine.set_brightness(4096), Err(HalError::InvalidAlignment));
}

#[test]
fn pmic_pwrkey_resin_and_gpio_keys_button_event_decoder() {
    let mut pmic_mem = vec![0u32; 0x200];
    let mut gpio_mem = vec![0u32; 0x20];
    let pmic_base = pmic_mem.as_mut_ptr() as u64;
    let gpio_base = gpio_mem.as_mut_ptr() as u64;
    let pmic_regs = MmioRegion::new(pmic_base);
    let gpio_regs = MmioRegion::new(gpio_base);
    let mut engine = new_sm7635_pmic_engine(Some(pmic_base), Some(gpio_base));

    let mut events = [ButtonEvent {
        key: HardwareKey::Power,
        action: KeyAction::Release,
        timestamp_ms: 0,
        combo: HardwareKeyCombo::None,
    }; 4];

    // Press Power + Volume Down (pmic_pwrkey + pmic_resin) -> Screenshot combo!
    pmic_regs.write32(
        PMIC_PON_INT_RT_STS,
        PMIC_PON_KPDPWR_N_BIT | PMIC_PON_RESIN_N_BIT,
    );
    let n = engine.poll_hardware_buttons(1000, &mut events);
    assert_eq!(n, 2);
    assert_eq!(events[0].key, HardwareKey::Power);
    assert_eq!(events[0].action, KeyAction::Press);
    assert_eq!(events[0].combo, HardwareKeyCombo::Screenshot);
    assert_eq!(events[1].key, HardwareKey::VolumeDown);
    assert_eq!(events[1].action, KeyAction::Press);
    assert_eq!(events[0].to_input_event_abi().kind, INPUT_KIND_HW_BUTTON);

    // Hold Power past long-press threshold (1000 + 800 = 1800 ms) while pressing VolUp
    gpio_regs.write32(0x04, GPIO_KEYS_VOL_UP_BIT);
    let n2 = engine.poll_hardware_buttons(1800, &mut events);
    assert_eq!(n2, 2);
    assert_eq!(events[0].key, HardwareKey::Power);
    assert_eq!(events[0].action, KeyAction::LongPress);
    assert_eq!(events[1].key, HardwareKey::VolumeUp);
    assert_eq!(events[1].action, KeyAction::Press);

    // Release all keys
    pmic_regs.write32(PMIC_PON_INT_RT_STS, 0);
    gpio_regs.write32(0x04, 0);
    let n3 = engine.poll_hardware_buttons(2000, &mut events);
    assert_eq!(n3, 3);
    assert!(events[..3].iter().all(|e| e.action == KeyAction::Release));
}

#[test]
fn system_power_modes_all_five_profiles_auto_step_down_and_big_cluster_parking() {
    let mut pmic_mem = vec![0u32; 0x200];
    let base = pmic_mem.as_mut_ptr() as u64;
    let regs = MmioRegion::new(base);
    let mut engine = new_sm7635_pmic_engine(Some(base), None);

    // Verify monotonic scaling across all 5 PowerModes and big-cluster parking in UltraSaver
    let modes = [
        PowerMode::UltraSaver,
        PowerMode::PowerSaver,
        PowerMode::Balanced,
        PowerMode::Performance,
        PowerMode::MaxTurbo,
    ];
    let mut prev_gpu = 0u32;
    let mut prev_hz = 0u16;
    for mode in modes {
        let p = engine.set_power_mode(mode).expect("set_power_mode");
        assert_eq!(engine.active_power_profile(), p);
        assert_eq!(regs.read32(PMIC_PWRMODE_ACTIVE), mode as u32);
        assert_eq!(regs.read32(PMIC_PWRMODE_GPU_MHZ), p.gpu_max_mhz);
        assert!(p.gpu_max_mhz > prev_gpu);
        assert!(p.display_max_hz > prev_hz);
        prev_gpu = p.gpu_max_mhz;
        prev_hz = p.display_max_hz;
    }

    // Verify MaxTurbo peak Adreno 810 (1050 MHz) & 144 Hz pOLED
    let turbo = engine.active_power_profile();
    assert_eq!(turbo.gpu_max_mhz, 1050);
    assert_eq!(turbo.display_max_hz, 144);
    assert!(!turbo.park_big_cluster);
    assert!(!turbo.idle_tickless);

    // Switching to UltraSaver parks 4x Cortex-A720 big cluster, caps OLED brightness to 1024,
    // sets Adreno 810 to 300 MHz, 30 Hz refresh, and enables tickless idle
    engine.set_brightness(3800).expect("high brightness");
    let ultra = engine.set_power_mode(PowerMode::UltraSaver).expect("ultra");
    assert!(ultra.park_big_cluster);
    assert_eq!(ultra.big_cpu_max_khz, 0);
    assert_eq!(ultra.gpu_max_mhz, 300);
    assert_eq!(ultra.display_max_hz, 30);
    assert!(ultra.idle_tickless);
    assert_eq!(engine.brightness().level, ultra.brightness_cap);
    assert_eq!(
        regs.read32(PMIC_PWRMODE_FLAGS),
        PMIC_PWRMODE_FLAG_PARK_BIG | PMIC_PWRMODE_FLAG_TICKLESS
    );

    // Auto-selection: low battery (<= 15%, unplugged) steps down to PowerSaver
    let mut bwire = [0u8; 32];
    BatteryStatus {
        soc_pct: 14,
        voltage_mv: 3650,
        current_ma: -400,
        temp_deci_c: 310,
        state: ChargingState::Discharging,
    }
    .encode_glink_resp(&mut bwire)
    .unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(
        engine.auto_select_power_mode().expect("auto low batt"),
        PowerMode::PowerSaver
    );

    // Auto-selection: critical battery (<= 5%, unplugged) drops to UltraSaver (parks big cluster)
    BatteryStatus {
        soc_pct: 4,
        voltage_mv: 3450,
        current_ma: -300,
        temp_deci_c: 300,
        state: ChargingState::Discharging,
    }
    .encode_glink_resp(&mut bwire)
    .unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(
        engine.auto_select_power_mode().expect("auto crit batt"),
        PowerMode::UltraSaver
    );
    assert!(engine.active_power_profile().park_big_cluster);

    // Auto-selection: plugged into 68W TurboPower at healthy temp -> unlocks Performance!
    BatteryStatus {
        soc_pct: 50,
        voltage_mv: 4050,
        current_ma: 6000,
        temp_deci_c: 330,
        state: ChargingState::Charging,
    }
    .encode_glink_resp(&mut bwire)
    .unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    let mut uwire = [0u8; 24];
    UsbCPdStatus {
        connected: true,
        power_role: UsbCPowerRole::Sink,
        data_role: UsbCDataRole::Ufp,
        voltage_mv: TURBOPOWER_PPS_VOLTAGE_MV,
        current_ma: TURBOPOWER_MAX_CURRENT_MA,
        pps_active: true,
    }
    .encode_glink_msg(&mut uwire)
    .unwrap();
    engine.handle_glink_rx(&uwire).unwrap();
    assert_eq!(
        engine.auto_select_power_mode().expect("auto 68w perf"),
        PowerMode::Performance
    );
    assert!(!engine.active_power_profile().park_big_cluster);

    // Auto-selection: high thermal (>= 42.0 C) steps down to PowerSaver even on 68W charger!
    BatteryStatus {
        soc_pct: 65,
        voltage_mv: 4180,
        current_ma: 4500,
        temp_deci_c: 425,
        state: ChargingState::ThermalThrottled,
    }
    .encode_glink_resp(&mut bwire)
    .unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(
        engine.auto_select_power_mode().expect("auto high thermal"),
        PowerMode::PowerSaver
    );

    // Auto-selection: critical thermal (>= 45.0 C) steps down to UltraSaver
    BatteryStatus {
        soc_pct: 68,
        voltage_mv: 4200,
        current_ma: 1000,
        temp_deci_c: 455,
        state: ChargingState::ThermalThrottled,
    }
    .encode_glink_resp(&mut bwire)
    .unwrap();
    engine.handle_glink_rx(&bwire).unwrap();
    assert_eq!(
        engine.auto_select_power_mode().expect("auto crit thermal"),
        PowerMode::UltraSaver
    );
    assert!(engine.active_power_profile().park_big_cluster);
}
