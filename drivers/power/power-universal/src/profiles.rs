//! Static `PowerChipDescriptor` hardware profiles, thermal fan curves, and lookup registry.

use kernel_driver_kit::power_crtp::{
    FanCurvePoint, PowerChipDescriptor, PowerTransport, SystemPowerMode,
};

/// AMD Strix Halo configurable TDP envelope (`45W..=120W` cTDP via SMU/CPPC).
pub const AMD_STRIX_HALO_CTDP_MIN_W: u16 = 45;
pub const AMD_STRIX_HALO_CTDP_MAX_W: u16 = 120;

/// Common MMIO register offsets for ACPI-EC/SMU and PMIC GLink transports.
pub const POWER_REG_MODE: u64 = 0x0000;
pub const POWER_REG_CTDP_WATTS: u64 = 0x0004;
pub const POWER_REG_CHARGE_LIMIT_W: u64 = 0x0008;
pub const POWER_REG_CHARGE_ENABLE: u64 = 0x000C;
pub const POWER_REG_BACKLIGHT_12B: u64 = 0x0010;
pub const POWER_REG_HAPTICS_EFFECT: u64 = 0x0014;
pub const POWER_REG_HAPTICS_INTENSITY: u64 = 0x0018;
pub const POWER_REG_FAN_DUTY: u64 = 0x0020;
pub const POWER_REG_FAN_RPM: u64 = 0x0024;
pub const POWER_REG_WIRELESS_QI2_W: u64 = 0x0028;

/// Apple Silicon SMC RTKit application endpoint & FourCC SMC keys.
pub const APPLE_SMC_RTKIT_ENDPOINT: u8 = 0x20;
pub const SMC_KEY_POWER_MODE: u32 = u32::from_be_bytes(*b"PMOD");
pub const SMC_KEY_CHARGE_LIMIT: u32 = u32::from_be_bytes(*b"CH0B");
pub const SMC_KEY_BACKLIGHT: u32 = u32::from_be_bytes(*b"BLIT");
pub const SMC_KEY_FAN0_TARGET: u32 = u32::from_be_bytes(*b"F0Tg");
pub const SMC_KEY_FAN1_TARGET: u32 = u32::from_be_bytes(*b"F1Tg");

/// Default 4-point fan curve tuned for AMD Strix Halo (`45W..=120W` APU cooling).
pub const AMD_STRIX_HALO_FAN_CURVE: [FanCurvePoint; 4] = [
    FanCurvePoint {
        temp_decideg_c: 420,
        duty_pct: 15,
    },
    FanCurvePoint {
        temp_decideg_c: 600,
        duty_pct: 45,
    },
    FanCurvePoint {
        temp_decideg_c: 780,
        duty_pct: 80,
    },
    FanCurvePoint {
        temp_decideg_c: 920,
        duty_pct: 100,
    },
];

/// Default 4-point whisper-quiet dual-fan curve tuned for Apple M5 Max MacBook Pro SMC.
pub const APPLE_M5_MAX_DUAL_FAN_CURVE: [FanCurvePoint; 4] = [
    FanCurvePoint {
        temp_decideg_c: 480,
        duty_pct: 0,
    },
    FanCurvePoint {
        temp_decideg_c: 650,
        duty_pct: 30,
    },
    FanCurvePoint {
        temp_decideg_c: 820,
        duty_pct: 70,
    },
    FanCurvePoint {
        temp_decideg_c: 950,
        duty_pct: 100,
    },
];

/// AMD Ryzen AI Max+ PRO 395 ACPI-EC + SMU + CPPC (45W–120W cTDP, fan curve, USB4 PD 140W).
pub const AMD_STRIX_HALO_ACPI_SMU: PowerChipDescriptor = PowerChipDescriptor {
    name: "amd-strix-halo-acpi-smu",
    vendor: "AMD",
    transport: PowerTransport::AmdAcpiEcSmu,
    mmio_base: 0xFED8_1000,
    max_charge_watts: 140,
    supports_fan: true,
    supports_haptics: false,
    supports_usb_pd: true,
    firmware_path: "firmware/power/amd/smu_strix_halo.bin",
};

/// Apple M5 Max SMC over `rtkit_crtp::RtkitMailbox` (140W MagSafe/USB-C PD, dual fan curve, thermal sensors).
pub const APPLE_M5_MAX_SMC: PowerChipDescriptor = PowerChipDescriptor {
    name: "apple-m5-max-smc",
    vendor: "Apple",
    transport: PowerTransport::AppleSmcRtkit,
    mmio_base: 0x0290_4000_0000,
    max_charge_watts: 140,
    supports_fan: true,
    supports_haptics: false,
    supports_usb_pd: true,
    firmware_path: "firmware/power/apple/smc_m5_max.bin",
};

/// Samsung Galaxy S25 Ultra (`SM-S938W`) PMIC GLink + 45W Super Fast Charging 2.0 + Qi2 + LRA haptics.
pub const QCOM_SM8750_PMIC: PowerChipDescriptor = PowerChipDescriptor {
    name: "qcom-sm8750-pmic",
    vendor: "Qualcomm",
    transport: PowerTransport::QcomPmicGlink,
    mmio_base: 0x1799_0000,
    max_charge_watts: 45,
    supports_fan: false,
    supports_haptics: true,
    supports_usb_pd: true,
    firmware_path: "firmware/power/qcom/sm8750_pmic_glink.bin",
};

/// Motorola Edge 70 Fusion PMIC GLink + 68W TurboPower + LRA haptics.
pub const QCOM_SM7635_PMIC: PowerChipDescriptor = PowerChipDescriptor {
    name: "qcom-sm7635-pmic",
    vendor: "Qualcomm",
    transport: PowerTransport::QcomPmicGlink,
    mmio_base: 0x1799_0000,
    max_charge_watts: 68,
    supports_fan: false,
    supports_haptics: true,
    supports_usb_pd: true,
    firmware_path: "firmware/power/qcom/sm7635_pmic_glink.bin",
};

/// Complete static registry of all supported universal power/PMIC/EC/SMC descriptors.
pub const POWER_CHIP_REGISTRY: &[&'static PowerChipDescriptor] = &[
    &AMD_STRIX_HALO_ACPI_SMU,
    &APPLE_M5_MAX_SMC,
    &QCOM_SM8750_PMIC,
    &QCOM_SM7635_PMIC,
];

/// Returns the static slice of all registered universal power descriptors.
#[inline]
pub const fn registry() -> &'static [&'static PowerChipDescriptor] {
    POWER_CHIP_REGISTRY
}

/// Looks up a power chip descriptor by exact profile name.
pub fn lookup_by_name(name: &str) -> Option<&'static PowerChipDescriptor> {
    let mut i = 0;
    while i < POWER_CHIP_REGISTRY.len() {
        let desc = POWER_CHIP_REGISTRY[i];
        if desc.name.as_bytes() == name.as_bytes() {
            return Some(desc);
        }
        i += 1;
    }
    None
}

/// Looks up the first power chip descriptor matching `transport`.
pub fn lookup_by_transport(transport: PowerTransport) -> Option<&'static PowerChipDescriptor> {
    let mut i = 0;
    while i < POWER_CHIP_REGISTRY.len() {
        let desc = POWER_CHIP_REGISTRY[i];
        if desc.transport == transport {
            return Some(desc);
        }
        i += 1;
    }
    None
}

/// Maps `SystemPowerMode` onto the AMD Strix Halo cTDP envelope (`45W..=120W`).
#[inline]
pub const fn amd_strix_halo_ctdp_watts(mode: SystemPowerMode) -> u16 {
    match mode {
        SystemPowerMode::UltraSaver => 45,
        SystemPowerMode::BatterySaver => 55,
        SystemPowerMode::Balanced => 75,
        SystemPowerMode::Performance => 100,
        SystemPowerMode::Turbo => 120,
    }
}

/// Returns whether a descriptor's platform supports Qi2 magnetic wireless charging (up to 15W).
#[inline]
pub fn supports_qi2_wireless(desc: &PowerChipDescriptor) -> bool {
    desc.name.as_bytes() == QCOM_SM8750_PMIC.name.as_bytes()
}

/// Returns the platform-specific default fan curve for a power descriptor.
#[inline]
pub const fn default_fan_curve_for(desc: &PowerChipDescriptor) -> [FanCurvePoint; 4] {
    match desc.transport {
        PowerTransport::AmdAcpiEcSmu => AMD_STRIX_HALO_FAN_CURVE,
        PowerTransport::AppleSmcRtkit => APPLE_M5_MAX_DUAL_FAN_CURVE,
        PowerTransport::QcomPmicGlink => kernel_driver_kit::power_crtp::DEFAULT_FAN_CURVE,
    }
}
