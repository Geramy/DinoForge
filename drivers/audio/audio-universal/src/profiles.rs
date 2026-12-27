//! Static `AudioChipDescriptor` hardware profiles and lookup registry.

use kernel_driver_kit::audio_crtp::{AudioChipDescriptor, AudioTransport};

/// Common universal audio MMIO register offsets programmed via `reg_knobs` and transport helpers.
pub const AUDIO_REG_CTRL: u32 = 0x0000;
pub const AUDIO_REG_CLOCK_CFG: u32 = 0x0004;
pub const AUDIO_REG_AMP_EN: u32 = 0x0008;
pub const AUDIO_REG_ROUTE: u32 = 0x000C;
pub const AUDIO_REG_VOLUME: u32 = 0x0010;
pub const AUDIO_REG_PB_CFG: u32 = 0x0020;
pub const AUDIO_REG_PB_CTL: u32 = 0x0024;
pub const AUDIO_REG_PB_BYTES: u32 = 0x0028;
pub const AUDIO_REG_PB_DOORBELL: u32 = 0x002C;
pub const AUDIO_REG_CAP_CFG: u32 = 0x0030;
pub const AUDIO_REG_CAP_CTL: u32 = 0x0034;
pub const AUDIO_REG_CAP_BYTES: u32 = 0x0038;
pub const AUDIO_REG_DMIC_NC_CTL: u32 = 0x0040;
pub const AUDIO_REG_VOICE_CTL: u32 = 0x0044;
pub const AUDIO_REG_VOICE_RATE: u32 = 0x0048;

const AMD_STRIX_HALO_KNOBS: &[(u32, u32)] = &[
    (AUDIO_REG_CTRL, 0x0000_0063),      // ACP v6.3 + HDA controller enable
    (AUDIO_REG_CLOCK_CFG, 192_000),     // 192 kHz master BCLK/MCLK root
    (AUDIO_REG_AMP_EN, 0x0000_000F),    // 4 speaker amps enabled
    (AUDIO_REG_DMIC_NC_CTL, 0x0000_0002), // 2-DMIC PDM array ready
];

const APPLE_M5_MAX_MCA_KNOBS: &[(u32, u32)] = &[
    (AUDIO_REG_CTRL, 0x0000_0501),      // MCA cluster enable + sync clock
    (AUDIO_REG_CLOCK_CFG, 96_000),      // 96 kHz NCO master clock
    (AUDIO_REG_AMP_EN, 0x0000_003F),    // 6x TAS2764 smart amps enabled
    (AUDIO_REG_DMIC_NC_CTL, 0x0000_0003), // 3-mic studio beamforming array
];

const QCOM_SM8750_LPASS_KNOBS: &[(u32, u32)] = &[
    (AUDIO_REG_CTRL, 0x0000_8750),      // SM8750 LPASS ADSP GPR v2 enable
    (AUDIO_REG_CLOCK_CFG, 192_000),     // 192 kHz SoundWire / LPAIF clock
    (AUDIO_REG_AMP_EN, 0x0000_0003),    // Stereo AKG/Cirrus smart amps
    (AUDIO_REG_DMIC_NC_CTL, 0x0000_0003), // 3-DMIC PDM noise cancellation
];

const QCOM_SM7635_LPASS_KNOBS: &[(u32, u32)] = &[
    (AUDIO_REG_CTRL, 0x0000_7635),      // SM7635 LPASS ADSP GPR v2 enable
    (AUDIO_REG_CLOCK_CFG, 96_000),      // 96 kHz LPAIF / SoundWire clock
    (AUDIO_REG_AMP_EN, 0x0000_0003),    // Dual WSA883x/WSA884x speaker amps
    (AUDIO_REG_DMIC_NC_CTL, 0x0000_0002), // Dual DMIC PDM array
];

/// AMD Ryzen AI Max+ PRO 395 ACP v6.3 + HD Audio codec (PCIe/MMIO, 192 kHz, 4 speakers, 2 DMICs).
pub const AMD_STRIX_HALO_ACP_HDA: AudioChipDescriptor = AudioChipDescriptor {
    name: "amd-strix-halo-acp-hda",
    vendor: "AMD",
    transport: AudioTransport::HdaAcp,
    mmio_base: 0xFD30_0000,
    irq: 48,
    max_sample_rate: 192_000,
    amp_count: 4,
    dmic_count: 2,
    firmware_path: "firmware/audio/amd/acp_strix_halo.bin",
    reg_knobs: AMD_STRIX_HALO_KNOBS,
};

/// Apple M5 Max MCA + 6x TAS2764 smart amps + 3-mic studio array (`AudioTransport::AppleMca`, 96 kHz).
pub const APPLE_M5_MAX_MCA: AudioChipDescriptor = AudioChipDescriptor {
    name: "apple-m5-max-mca",
    vendor: "Apple",
    transport: AudioTransport::AppleMca,
    mmio_base: 0x029B_0000_0000,
    irq: 112,
    max_sample_rate: 96_000,
    amp_count: 6,
    dmic_count: 3,
    firmware_path: "firmware/audio/apple/mca_m5_max.bin",
    reg_knobs: APPLE_M5_MAX_MCA_KNOBS,
};

/// Samsung Galaxy S25 Ultra (`SM-S938W`) Qualcomm SM8750 LPASS ADSP + Stereo AKG/Cirrus amps + 3 DMICs.
pub const QCOM_SM8750_LPASS: AudioChipDescriptor = AudioChipDescriptor {
    name: "qcom-sm8750-lpass",
    vendor: "Qualcomm",
    transport: AudioTransport::QcomGpr,
    mmio_base: 0x0680_0000,
    irq: 192,
    max_sample_rate: 192_000,
    amp_count: 2,
    dmic_count: 3,
    firmware_path: "firmware/audio/qcom/sm8750_adsp.mbn",
    reg_knobs: QCOM_SM8750_LPASS_KNOBS,
};

/// Motorola Edge 70 Fusion Qualcomm SM7635 LPASS ADSP + Dual WSA883x/884x + 2 DMICs.
pub const QCOM_SM7635_LPASS: AudioChipDescriptor = AudioChipDescriptor {
    name: "qcom-sm7635-lpass",
    vendor: "Qualcomm",
    transport: AudioTransport::QcomGpr,
    mmio_base: 0x0680_0000,
    irq: 194,
    max_sample_rate: 96_000,
    amp_count: 2,
    dmic_count: 2,
    firmware_path: "firmware/audio/qcom/sm7635_adsp.mbn",
    reg_knobs: QCOM_SM7635_LPASS_KNOBS,
};

/// Complete static registry of all supported universal audio chip descriptors.
pub const AUDIO_CHIP_REGISTRY: &[&'static AudioChipDescriptor] = &[
    &AMD_STRIX_HALO_ACP_HDA,
    &APPLE_M5_MAX_MCA,
    &QCOM_SM8750_LPASS,
    &QCOM_SM7635_LPASS,
];

/// Returns the static slice of all registered universal audio descriptors.
#[inline]
pub const fn registry() -> &'static [&'static AudioChipDescriptor] {
    AUDIO_CHIP_REGISTRY
}

/// Looks up a chip descriptor by exact profile name (e.g. `"amd-strix-halo-acp-hda"`).
pub fn lookup_by_name(name: &str) -> Option<&'static AudioChipDescriptor> {
    let mut i = 0;
    while i < AUDIO_CHIP_REGISTRY.len() {
        let desc = AUDIO_CHIP_REGISTRY[i];
        if desc.name.as_bytes() == name.as_bytes() {
            return Some(desc);
        }
        i += 1;
    }
    None
}

/// Looks up the first chip descriptor matching a given `AudioTransport`.
pub fn lookup_by_transport(transport: AudioTransport) -> Option<&'static AudioChipDescriptor> {
    let mut i = 0;
    while i < AUDIO_CHIP_REGISTRY.len() {
        let desc = AUDIO_CHIP_REGISTRY[i];
        if desc.transport == transport {
            return Some(desc);
        }
        i += 1;
    }
    None
}
