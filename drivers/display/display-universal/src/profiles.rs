//! Static `DisplayChipDescriptor` hardware profiles, mode tables, peak nit ranges, and lookup registry.

use kernel_driver_kit::display_crtp::{DisplayChipDescriptor, DisplayMode, DisplayTransport};

/// Common universal display MMIO register offsets (per-pipe stride `0x40` for pipes 0..N).
pub const DISP_REG_PIPE_STRIDE: u64 = 0x0040;
pub const DISP_REG_PIPE_SIZE: u64 = 0x0000;       // (width << 16) | height
pub const DISP_REG_PIPE_FMT_CTL: u64 = 0x0004;    // format + HDR + bpc flags
pub const DISP_REG_PIPE_VRR_HZ: u64 = 0x0008;     // active refresh / VRR target Hz
pub const DISP_REG_PIPE_FB_LO: u64 = 0x000C;      // framebuffer physical address low 32 bits
pub const DISP_REG_PIPE_FB_HI: u64 = 0x0010;      // framebuffer physical address high 32 bits
pub const DISP_REG_PIPE_STRIDE_B: u64 = 0x0014;   // framebuffer scanout stride in bytes
pub const DISP_REG_PIPE_FLIP_DB: u64 = 0x0018;    // atomic flip commit doorbell
pub const DISP_REG_BRIGHTNESS_NITS: u64 = 0x0200; // panel brightness / MIPI DCS 0x51 nits
pub const DISP_REG_DPMS_STATE: u64 = 0x0204;      // DPMS power state (0=On,1=Standby,2=Suspend,3=Off)

/// Apple Silicon DCP RTKit application endpoint & command opcodes (bits `[59:52]` of `msg0`).
pub const APPLE_DCP_RTKIT_ENDPOINT: u8 = 0x25;
pub const DCP_CMD_SET_MODE: u8 = 0x01;
pub const DCP_CMD_SET_VRR: u8 = 0x02;
pub const DCP_CMD_SWAP_SUBMIT: u8 = 0x03;
pub const DCP_CMD_SET_BRIGHTNESS: u8 = 0x04;
pub const DCP_CMD_SET_DPMS: u8 = 0x05;

/// Qualcomm MDSS hardware base address shared by SM8750 and SM7635.
pub const QCOM_MDSS_MMIO_BASE: u64 = 0x0AE0_0000;

/// Supported display modes for AMD Radeon 8060S DCN 3.5 (DP 2.1 UHBR20 / HDMI 2.1b, FreeSync VRR 48–240 Hz, HDR10).
pub const AMD_DCN35_MODES: &[DisplayMode] = &[
    DisplayMode {
        width: 3840,
        height: 2160,
        refresh_hz: 240,
        min_vrr_hz: 48,
        max_vrr_hz: 240,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 7680,
        height: 4320,
        refresh_hz: 60,
        min_vrr_hz: 48,
        max_vrr_hz: 60,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 2560,
        height: 1440,
        refresh_hz: 240,
        min_vrr_hz: 48,
        max_vrr_hz: 240,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 1920,
        height: 1080,
        refresh_hz: 120,
        min_vrr_hz: 48,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 8,
    },
];

/// Supported display modes for Apple M5 Max DCP (Liquid Retina XDR ProMotion 24–120 Hz + 6K XDR external).
pub const APPLE_M5_MAX_DCP_MODES: &[DisplayMode] = &[
    DisplayMode {
        width: 3456,
        height: 2234,
        refresh_hz: 120,
        min_vrr_hz: 24,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 3024,
        height: 1964,
        refresh_hz: 120,
        min_vrr_hz: 24,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 6016,
        height: 3384,
        refresh_hz: 60,
        min_vrr_hz: 0,
        max_vrr_hz: 0,
        hdr_supported: true,
        bpc: 10,
    },
];

/// Supported display modes for Samsung Galaxy S25 Ultra (`SM-S938W`) Dynamic AMOLED 2X LTPO `1–120 Hz`.
pub const SAMSUNG_S25_ULTRA_MODES: &[DisplayMode] = &[
    DisplayMode {
        width: 1440,
        height: 3120,
        refresh_hz: 120,
        min_vrr_hz: 1,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 1080,
        height: 2340,
        refresh_hz: 120,
        min_vrr_hz: 1,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 10,
    },
];

/// Supported display modes for Motorola Edge 70 Fusion `1272×2772` pOLED `144 Hz`.
pub const MOTO_EDGE70_FUSION_MODES: &[DisplayMode] = &[
    DisplayMode {
        width: 1272,
        height: 2772,
        refresh_hz: 144,
        min_vrr_hz: 60,
        max_vrr_hz: 144,
        hdr_supported: true,
        bpc: 10,
    },
    DisplayMode {
        width: 1272,
        height: 2772,
        refresh_hz: 120,
        min_vrr_hz: 60,
        max_vrr_hz: 120,
        hdr_supported: true,
        bpc: 10,
    },
];

/// Supported display modes for generic UEFI GOP linear framebuffer fallback.
pub const UEFI_GOP_MODES: &[DisplayMode] = &[
    DisplayMode {
        width: 1920,
        height: 1080,
        refresh_hz: 60,
        min_vrr_hz: 0,
        max_vrr_hz: 0,
        hdr_supported: false,
        bpc: 8,
    },
    DisplayMode {
        width: 1280,
        height: 720,
        refresh_hz: 60,
        min_vrr_hz: 0,
        max_vrr_hz: 0,
        hdr_supported: false,
        bpc: 8,
    },
    DisplayMode {
        width: 3840,
        height: 2160,
        refresh_hz: 60,
        min_vrr_hz: 0,
        max_vrr_hz: 0,
        hdr_supported: false,
        bpc: 8,
    },
];

/// AMD Radeon 8060S DCN 3.5 (DP 2.1 UHBR20 / HDMI 2.1b, 4 pipes, up to 7680x4320, FreeSync VRR 48-240 Hz, HDR10).
pub const AMD_DCN35_STRIX_HALO: DisplayChipDescriptor = DisplayChipDescriptor {
    name: "amd-dcn35-strix-halo",
    vendor: "AMD",
    transport: DisplayTransport::AmdDcn,
    mmio_base: 0xFD40_0000,
    max_pipes: 4,
    max_width: 7680,
    max_height: 4320,
    max_refresh_hz: 240,
    supports_vrr: true,
    supports_hdr: true,
    firmware_path: "firmware/amdgpu/dcn_3_5_dmcub.bin",
};

/// Apple M5 Max Display Coprocessor (`AppleDcpRtkit` over RTKit, Liquid Retina XDR + up to 5 external displays, ProMotion 24-120 Hz, 1600 nits HDR).
pub const APPLE_M5_MAX_DCP: DisplayChipDescriptor = DisplayChipDescriptor {
    name: "apple-m5-max-dcp",
    vendor: "Apple",
    transport: DisplayTransport::AppleDcpRtkit,
    mmio_base: 0x0231_C000_0000,
    max_pipes: 6, // 1 internal Liquid Retina XDR + up to 5 external displays
    max_width: 6016,
    max_height: 3384,
    max_refresh_hz: 120,
    supports_vrr: true,
    supports_hdr: true,
    firmware_path: "firmware/apple/dcp_m5_max.bin",
};

/// Samsung Galaxy S25 Ultra (`SM-S938W`) Dynamic AMOLED 2X `1440x3120` LTPO VRR `1-120 Hz`, 2600 nits peak.
pub const SAMSUNG_S25_ULTRA_MDSS: DisplayChipDescriptor = DisplayChipDescriptor {
    name: "samsung-s25-ultra-mdss",
    vendor: "Qualcomm/Samsung",
    transport: DisplayTransport::QcomMdssDsi,
    mmio_base: QCOM_MDSS_MMIO_BASE,
    max_pipes: 2,
    max_width: 1440,
    max_height: 3120,
    max_refresh_hz: 120,
    supports_vrr: true,
    supports_hdr: true,
    firmware_path: "firmware/display/qcom/sm8750_mdss_dsi.bin",
};

/// Motorola Edge 70 Fusion `1272x2772` pOLED `144 Hz` (`QcomMdssDsi`, MDSS @ `0x0AE0_0000`).
pub const MOTO_EDGE70_FUSION_MDSS: DisplayChipDescriptor = DisplayChipDescriptor {
    name: "moto-edge70-fusion-mdss",
    vendor: "Qualcomm/Motorola",
    transport: DisplayTransport::QcomMdssDsi,
    mmio_base: QCOM_MDSS_MMIO_BASE,
    max_pipes: 2,
    max_width: 1272,
    max_height: 2772,
    max_refresh_hz: 144,
    supports_vrr: true,
    supports_hdr: true,
    firmware_path: "firmware/display/qcom/sm7635_mdss_dsi.bin",
};

/// Generic UEFI GOP linear framebuffer fallback (`DisplayTransport::UefiGop`).
pub const UEFI_GOP_GENERIC: DisplayChipDescriptor = DisplayChipDescriptor {
    name: "uefi-gop-generic",
    vendor: "UEFI",
    transport: DisplayTransport::UefiGop,
    mmio_base: 0,
    max_pipes: 1,
    max_width: 3840,
    max_height: 2160,
    max_refresh_hz: 60,
    supports_vrr: false,
    supports_hdr: false,
    firmware_path: "",
};

/// Complete static registry of all supported universal display chip descriptors.
pub const DISPLAY_CHIP_REGISTRY: &[&'static DisplayChipDescriptor] = &[
    &AMD_DCN35_STRIX_HALO,
    &APPLE_M5_MAX_DCP,
    &SAMSUNG_S25_ULTRA_MDSS,
    &MOTO_EDGE70_FUSION_MDSS,
    &UEFI_GOP_GENERIC,
];

/// Returns the static slice of all registered universal display descriptors.
#[inline]
pub const fn registry() -> &'static [&'static DisplayChipDescriptor] {
    DISPLAY_CHIP_REGISTRY
}

/// Looks up a display chip descriptor by exact profile name.
pub fn lookup_by_name(name: &str) -> Option<&'static DisplayChipDescriptor> {
    let mut i = 0;
    while i < DISPLAY_CHIP_REGISTRY.len() {
        let desc = DISPLAY_CHIP_REGISTRY[i];
        if desc.name.as_bytes() == name.as_bytes() {
            return Some(desc);
        }
        i += 1;
    }
    None
}

/// Looks up the first display chip descriptor matching `transport`.
pub fn lookup_by_transport(transport: DisplayTransport) -> Option<&'static DisplayChipDescriptor> {
    let mut i = 0;
    while i < DISPLAY_CHIP_REGISTRY.len() {
        let desc = DISPLAY_CHIP_REGISTRY[i];
        if desc.transport == transport {
            return Some(desc);
        }
        i += 1;
    }
    None
}

/// Returns the static supported `DisplayMode` table for a given `DisplayChipDescriptor`.
pub fn supported_modes_for(desc: &DisplayChipDescriptor) -> &'static [DisplayMode] {
    if desc.name.as_bytes() == AMD_DCN35_STRIX_HALO.name.as_bytes() {
        AMD_DCN35_MODES
    } else if desc.name.as_bytes() == APPLE_M5_MAX_DCP.name.as_bytes() {
        APPLE_M5_MAX_DCP_MODES
    } else if desc.name.as_bytes() == SAMSUNG_S25_ULTRA_MDSS.name.as_bytes() {
        SAMSUNG_S25_ULTRA_MODES
    } else if desc.name.as_bytes() == MOTO_EDGE70_FUSION_MDSS.name.as_bytes() {
        MOTO_EDGE70_FUSION_MODES
    } else {
        UEFI_GOP_MODES
    }
}

/// Returns the calibrated `(min_nits, max_nits)` panel luminance range for a `DisplayChipDescriptor`.
pub fn nit_range_for(desc: &DisplayChipDescriptor) -> (u16, u16) {
    if desc.name.as_bytes() == SAMSUNG_S25_ULTRA_MDSS.name.as_bytes() {
        (1, 2600)
    } else if desc.name.as_bytes() == APPLE_M5_MAX_DCP.name.as_bytes() {
        (2, 1600)
    } else if desc.name.as_bytes() == MOTO_EDGE70_FUSION_MDSS.name.as_bytes() {
        (2, 1600)
    } else if desc.name.as_bytes() == AMD_DCN35_STRIX_HALO.name.as_bytes() {
        (5, 1000)
    } else {
        (10, 400)
    }
}
