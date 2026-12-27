//! Declarative camera subsystem and sensor profiles (`CameraSubsystemDescriptor`).

use kernel_driver_kit::camera_crtp::{
    CameraFacing, CameraSensorDescriptor, CameraSubsystemDescriptor, CameraTransport,
};

/// AMD Strix Halo USB Video Class (UVC 1.5 over xHCI): 4K/1080p RGB webcam + IR Windows Hello.
pub const AMD_STRIX_HALO_UVC_SENSORS: [CameraSensorDescriptor; 2] = [
    CameraSensorDescriptor {
        name: "uvc15-4k-rgb-webcam",
        facing: CameraFacing::Front,
        megapixels: 8,
        max_width: 3840,
        max_height: 2160,
        max_fps: 60,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x0081, // xHCI IN isochronous endpoint 1
        firmware_path: "",
    },
    CameraSensorDescriptor {
        name: "uvc15-ir-windows-hello",
        facing: CameraFacing::Front,
        megapixels: 2,
        max_width: 1920,
        max_height: 1080,
        max_fps: 30,
        has_ois: false,
        has_af: false,
        i2c_addr_or_ep: 0x0082, // xHCI IN isochronous endpoint 2
        firmware_path: "",
    },
];

/// AMD Ryzen AI Max+ PRO 395 (`Strix Halo`) USB UVC 1.5 camera subsystem descriptor.
pub const AMD_STRIX_HALO_UVC: CameraSubsystemDescriptor = CameraSubsystemDescriptor {
    name: "amd-strix-halo-uvc",
    vendor: "AMD",
    transport: CameraTransport::UsbUvc,
    mmio_base: 0,
    sensors: &AMD_STRIX_HALO_UVC_SENSORS,
    supports_dual_sync: false,
    firmware_path: "",
};

/// Apple M5 Max RTKit ISP sensors: 12 MP Center Stage webcam + Desk View virtual stream.
pub const APPLE_M5_MAX_ISP_SENSORS: [CameraSensorDescriptor; 2] = [
    CameraSensorDescriptor {
        name: "apple-12mp-center-stage",
        facing: CameraFacing::Front,
        megapixels: 12,
        max_width: 4032,
        max_height: 3024,
        max_fps: 60,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x0020, // RTKit ISP primary stream channel
        firmware_path: "firmware/apple/isp_m5_max.bin",
    },
    CameraSensorDescriptor {
        name: "apple-12mp-desk-view",
        facing: CameraFacing::Front,
        megapixels: 12,
        max_width: 3840,
        max_height: 2160,
        max_fps: 30,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x0021, // RTKit ISP Desk View simultaneous crop channel
        firmware_path: "firmware/apple/isp_m5_max.bin",
    },
];

/// Apple M5 Max RTKit ISP camera subsystem descriptor.
pub const APPLE_M5_MAX_ISP: CameraSubsystemDescriptor = CameraSubsystemDescriptor {
    name: "apple-m5-max-isp",
    vendor: "Apple",
    transport: CameraTransport::AppleIspRtkit,
    mmio_base: 0x0228_0000_0000,
    sensors: &APPLE_M5_MAX_ISP_SENSORS,
    supports_dual_sync: true,
    firmware_path: "firmware/apple/isp_m5_max.bin",
};

/// Samsung Galaxy S25 Ultra (`SM-S938W`, Snapdragon 8 Elite `SM8750`) 5-sensor Spectra CamSS array.
pub const SAMSUNG_S25_ULTRA_SENSORS: [CameraSensorDescriptor; 5] = [
    // 1. Back Main: 200 MP Samsung ISOCELL HP2 (OIS + PDAF, 16320x12240, 8K30/4K120)
    CameraSensorDescriptor {
        name: "samsung-isocell-hp2-200mp",
        facing: CameraFacing::BackMain,
        megapixels: 200,
        max_width: 16320,
        max_height: 12240,
        max_fps: 120,
        has_ois: true,
        has_af: true,
        i2c_addr_or_ep: 0x0010,
        firmware_path: "firmware/qcom/sm8750/hp2_ois.bin",
    },
    // 2. Back Periscope 5x: 50 MP Sony IMX854 (OIS + PDAF, 8160x6120)
    CameraSensorDescriptor {
        name: "sony-imx854-50mp-periscope-5x",
        facing: CameraFacing::BackPeriscope5x,
        megapixels: 50,
        max_width: 8160,
        max_height: 6120,
        max_fps: 60,
        has_ois: true,
        has_af: true,
        i2c_addr_or_ep: 0x001A,
        firmware_path: "firmware/qcom/sm8750/imx854_ois.bin",
    },
    // 3. Back Tele 3x: 10 MP Sony IMX754 (OIS + PDAF, 3648x2736)
    CameraSensorDescriptor {
        name: "sony-imx754-10mp-tele-3x",
        facing: CameraFacing::BackTele3x,
        megapixels: 10,
        max_width: 3648,
        max_height: 2736,
        max_fps: 60,
        has_ois: true,
        has_af: true,
        i2c_addr_or_ep: 0x001B,
        firmware_path: "firmware/qcom/sm8750/imx754_ois.bin",
    },
    // 4. Back Ultrawide: 50 MP Samsung ISOCELL JN3 120 deg (Dual-Pixel AF, 8160x6120)
    CameraSensorDescriptor {
        name: "samsung-isocell-jn3-50mp-uw",
        facing: CameraFacing::BackUltrawide,
        megapixels: 50,
        max_width: 8160,
        max_height: 6120,
        max_fps: 60,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x002D,
        firmware_path: "firmware/qcom/sm8750/jn3_cal.bin",
    },
    // 5. Front Selfie: 12 MP Samsung S5K3LU (Dual-Pixel AF, 4000x3000)
    CameraSensorDescriptor {
        name: "samsung-s5k3lu-12mp-front",
        facing: CameraFacing::Front,
        megapixels: 12,
        max_width: 4000,
        max_height: 3000,
        max_fps: 60,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x0020,
        firmware_path: "firmware/qcom/sm8750/s5k3lu_cal.bin",
    },
];

/// Samsung Galaxy S25 Ultra (`SM-S938W`) SM8750 Spectra CamSS (`0x0AC1_3000`) subsystem descriptor.
pub const SAMSUNG_S25_ULTRA_CAMSS: CameraSubsystemDescriptor = CameraSubsystemDescriptor {
    name: "samsung-s25-ultra-camss",
    vendor: "Qualcomm",
    transport: CameraTransport::QcomSpectraCamss,
    mmio_base: 0x0AC1_3000,
    sensors: &SAMSUNG_S25_ULTRA_SENSORS,
    supports_dual_sync: true,
    firmware_path: "firmware/qcom/sm8750/camera_icp.mbn",
};

/// Motorola Edge 70 Fusion (`SM7635`) triple-camera Spectra CamSS array:
/// 50 MP LYT-710 + 13 MP Ultrawide + 32 MP Front.
pub const MOTO_EDGE70_FUSION_SENSORS: [CameraSensorDescriptor; 3] = [
    CameraSensorDescriptor {
        name: "sony-lyt710-50mp",
        facing: CameraFacing::BackMain,
        megapixels: 50,
        max_width: 8192,
        max_height: 6144,
        max_fps: 60,
        has_ois: true,
        has_af: true,
        i2c_addr_or_ep: 0x001A,
        firmware_path: "firmware/qcom/sm7635/lyt710_ois.bin",
    },
    CameraSensorDescriptor {
        name: "moto-13mp-ultrawide",
        facing: CameraFacing::BackUltrawide,
        megapixels: 13,
        max_width: 4160,
        max_height: 3120,
        max_fps: 30,
        has_ois: false,
        has_af: true,
        i2c_addr_or_ep: 0x0020,
        firmware_path: "firmware/qcom/sm7635/uw13_cal.bin",
    },
    CameraSensorDescriptor {
        name: "moto-32mp-front",
        facing: CameraFacing::Front,
        megapixels: 32,
        max_width: 6560,
        max_height: 4928,
        max_fps: 30,
        has_ois: false,
        has_af: false,
        i2c_addr_or_ep: 0x0010,
        firmware_path: "firmware/qcom/sm7635/front32_cal.bin",
    },
];

/// Motorola Edge 70 Fusion (`SM7635`) Spectra CamSS (`0x0AC1_3000`) subsystem descriptor.
pub const MOTO_EDGE70_FUSION_CAMSS: CameraSubsystemDescriptor = CameraSubsystemDescriptor {
    name: "moto-edge70-fusion-camss",
    vendor: "Qualcomm",
    transport: CameraTransport::QcomSpectraCamss,
    mmio_base: 0x0AC1_3000,
    sensors: &MOTO_EDGE70_FUSION_SENSORS,
    supports_dual_sync: true,
    firmware_path: "firmware/qcom/sm7635/camera_tfe.mbn",
};

/// Static registry of all built-in universal camera subsystem descriptors.
pub const CAMERA_REGISTRY: &[&CameraSubsystemDescriptor] = &[
    &AMD_STRIX_HALO_UVC,
    &APPLE_M5_MAX_ISP,
    &SAMSUNG_S25_ULTRA_CAMSS,
    &MOTO_EDGE70_FUSION_CAMSS,
];

/// Returns the complete static camera subsystem registry.
pub const fn registry() -> &'static [&'static CameraSubsystemDescriptor] {
    CAMERA_REGISTRY
}

/// Looks up a camera subsystem descriptor by canonical name.
pub fn lookup_by_name(name: &str) -> Option<&'static CameraSubsystemDescriptor> {
    for &desc in CAMERA_REGISTRY {
        if desc.name == name {
            return Some(desc);
        }
    }
    None
}

/// Looks up the first camera subsystem descriptor matching `transport`.
pub fn lookup_by_transport(transport: CameraTransport) -> Option<&'static CameraSubsystemDescriptor> {
    for &desc in CAMERA_REGISTRY {
        if desc.transport == transport {
            return Some(desc);
        }
    }
    None
}
