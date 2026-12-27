//! Static declarative NPU silicon descriptors and registry (`NpuChipDescriptor`).

/// Hardware transport protocol used by a Ring-0 NPU accelerator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpuTransport {
    /// AMD XDNA 2 PCIe ERT mailbox + BAR0 command doorbell.
    AmdXdnaErtPcie,
    /// Apple Silicon ANE coprocessor over ASC/AKF RTKit v12 mailbox MMIO.
    AppleRtkitMmio,
    /// Qualcomm Hexagon NSP FastRPC/GLINK MMIO doorbell.
    QcomFastRpcNspMmio,
}

/// Firmware container format validated before DMA staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpuFirmwareFormat {
    /// AMD XDNA 2 `npu.sbin` (accepts `XDNA` / `xclb` / ELF `\x7FELF` magic).
    AmdXdnaSbin,
    /// Apple M5 Max ANE firmware (accepts `ANE5` / `IM4P` / Mach-O 64 magic).
    AppleAneMachO,
    /// Qualcomm Hexagon CDSP MBN container (accepts ELF `\x7FELF` or `MBN0` magic).
    QualcommCdspMbn,
}

/// Silicon-specific MMIO register offsets and RTKit endpoint bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuRegKnobs {
    pub doorbell_offset: u64,
    pub status_offset: u64,
    pub fence_lo_offset: u64,
    pub fence_hi_offset: u64,
    pub fw_base_lo_offset: u64,
    pub fw_base_hi_offset: u64,
    pub fw_len_offset: u64,
    pub fw_ctrl_offset: u64,
    pub cmd_iova_lo_offset: u64,
    pub cmd_iova_hi_offset: u64,
    pub cmd_len_offset: u64,
    pub rtkit_app_endpoint: u8,
}

/// Declarative hardware profile for an NPU accelerator supported by `UniversalNpuHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuChipDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub isa_name: &'static str,
    pub transport: NpuTransport,
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub mmio_base: u64,
    pub mmio_size: usize,
    pub tops_int8: u32,
    pub compute_units: u32,
    pub max_queues: u16,
    pub unified_memory: bool,
    pub default_memory_bytes: u64,
    pub gpu_coschedule_supported: bool,
    pub gpu_neural_accel_units: u32,
    pub features_summary: &'static str,
    pub firmware_path: &'static str,
    pub fw_format: NpuFirmwareFormat,
    pub regs: NpuRegKnobs,
}

/// Standard AMD XDNA 2 ERT BAR0 register offsets.
const AMD_XDNA2_REGS: NpuRegKnobs = NpuRegKnobs {
    doorbell_offset: 0x0000_0020,
    status_offset: 0x0000_0024,
    fence_lo_offset: 0x0000_0028,
    fence_hi_offset: 0x0000_002C,
    fw_base_lo_offset: 0x0000_0040,
    fw_base_hi_offset: 0x0000_0044,
    fw_len_offset: 0x0000_0048,
    fw_ctrl_offset: 0x0000_004C,
    cmd_iova_lo_offset: 0x0000_0060,
    cmd_iova_hi_offset: 0x0000_0064,
    cmd_len_offset: 0x0000_0068,
    rtkit_app_endpoint: 0,
};

/// Apple Silicon ANE RTKit application endpoint (`0x20`).
const APPLE_ANE_REGS: NpuRegKnobs = NpuRegKnobs {
    doorbell_offset: 0x0000_0800,
    status_offset: 0x0000_0110,
    fence_lo_offset: 0x0000_0830,
    fence_hi_offset: 0x0000_0834,
    fw_base_lo_offset: 0x0000_0000,
    fw_base_hi_offset: 0x0000_0000,
    fw_len_offset: 0x0000_0000,
    fw_ctrl_offset: 0x0000_0000,
    cmd_iova_lo_offset: 0x0000_0000,
    cmd_iova_hi_offset: 0x0000_0000,
    cmd_len_offset: 0x0000_0000,
    rtkit_app_endpoint: 0x20,
};

/// Qualcomm Hexagon NSP FastRPC/GLINK MMIO register offsets (relative to `0x0830_0000`).
const QCOM_NSP_REGS: NpuRegKnobs = NpuRegKnobs {
    doorbell_offset: 0x0000_0010,
    status_offset: 0x0000_0014,
    fence_lo_offset: 0x0000_0018,
    fence_hi_offset: 0x0000_001C,
    fw_base_lo_offset: 0x0000_0030,
    fw_base_hi_offset: 0x0000_0034,
    fw_len_offset: 0x0000_0038,
    fw_ctrl_offset: 0x0000_003C,
    cmd_iova_lo_offset: 0x0000_0050,
    cmd_iova_hi_offset: 0x0000_0054,
    cmd_len_offset: 0x0000_0058,
    rtkit_app_endpoint: 0,
};

/// AMD Ryzen AI Max+ PRO 395 (`Strix Halo`) XDNA 2 AIE2P NPU.
pub const AMD_XDNA2_STRIX_HALO: NpuChipDescriptor = NpuChipDescriptor {
    name: "amd-xdna2-strix-halo",
    vendor: "AMD",
    isa_name: "xdna2_aie2p",
    transport: NpuTransport::AmdXdnaErtPcie,
    pci_vendor: 0x1022,
    pci_device: 0x17F0,
    mmio_base: 0,
    mmio_size: 0x10000,
    tops_int8: 50,
    compute_units: 32, // 32 AIE2P tiles (4x8 column array)
    max_queues: 16,
    unified_memory: true,
    default_memory_bytes: 64 * 1024 * 1024 * 1024, // Up to 128 GiB unified LPDDR5X
    gpu_coschedule_supported: false,
    gpu_neural_accel_units: 0,
    features_summary: "XDNA2 AIE2P 32-tile ERT mailbox INT8/BF16 BlockFP16",
    firmware_path: "firmware/amdnpu/17f0_10/npu.sbin",
    fw_format: NpuFirmwareFormat::AmdXdnaSbin,
    regs: AMD_XDNA2_REGS,
};

/// Apple M5 Max 16-Core Neural Engine + GPU Neural-Accelerator co-scheduling.
pub const APPLE_M5_MAX_ANE: NpuChipDescriptor = NpuChipDescriptor {
    name: "apple-m5-max-ane",
    vendor: "Apple",
    isa_name: "apple_ane_m5_max",
    transport: NpuTransport::AppleRtkitMmio,
    pci_vendor: 0,
    pci_device: 0,
    mmio_base: 0x026C_0000_0000,
    mmio_size: 0x4000,
    tops_int8: 60,
    compute_units: 16, // 16 neural engine cores
    max_queues: 8,
    unified_memory: true,
    default_memory_bytes: 64 * 1024 * 1024 * 1024, // Unified LPDDR5X
    gpu_coschedule_supported: true,
    gpu_neural_accel_units: 40, // 40-core M5 Max GPU neural accelerators
    features_summary: "16-core ANE RTKit v12 + M5 Max GPU Neural-Accelerator Co-Scheduling",
    firmware_path: "firmware/apple/ane_m5_max.bin",
    fw_format: NpuFirmwareFormat::AppleAneMachO,
    regs: APPLE_ANE_REGS,
};

/// Samsung Galaxy S25 Ultra (`SM-S938W`) Snapdragon 8 Elite (`SM8750`) Hexagon v79 NPU.
pub const QCOM_HEXAGON_V79_SM8750: NpuChipDescriptor = NpuChipDescriptor {
    name: "qcom-hexagon-v79-sm8750",
    vendor: "Qualcomm",
    isa_name: "hexagon_v79",
    transport: NpuTransport::QcomFastRpcNspMmio,
    pci_vendor: 0,
    pci_device: 0,
    mmio_base: 0x0830_0000,
    mmio_size: 0x10000,
    tops_int8: 75,
    compute_units: 8, // Hexagon v79 HVX + HMX tensor clusters
    max_queues: 8,
    unified_memory: true,
    default_memory_bytes: 12 * 1024 * 1024 * 1024, // 12 GiB LPDDR5X
    gpu_coschedule_supported: false,
    gpu_neural_accel_units: 0,
    features_summary: "Hexagon v79 HVX+HMX FastRPC/NSP SM8750",
    firmware_path: "firmware/qcom/sm8750/cdsp.mbn",
    fw_format: NpuFirmwareFormat::QualcommCdspMbn,
    regs: QCOM_NSP_REGS,
};

/// Motorola Edge 70 Fusion (`SM7635`) Qualcomm Hexagon v73 NPU.
pub const QCOM_HEXAGON_V73_SM7635: NpuChipDescriptor = NpuChipDescriptor {
    name: "qcom-hexagon-v73-sm7635",
    vendor: "Qualcomm",
    isa_name: "hexagon_v73",
    transport: NpuTransport::QcomFastRpcNspMmio,
    pci_vendor: 0,
    pci_device: 0,
    mmio_base: 0x0830_0000,
    mmio_size: 0x10000,
    tops_int8: 24,
    compute_units: 4, // Hexagon v73 HVX vector units
    max_queues: 4,
    unified_memory: true,
    default_memory_bytes: 12 * 1024 * 1024 * 1024, // 12 GiB LPDDR5
    gpu_coschedule_supported: false,
    gpu_neural_accel_units: 0,
    features_summary: "Hexagon v73 HVX FastRPC/NSP SM7635",
    firmware_path: "firmware/qcom/sm7635/cdsp.mbn",
    fw_format: NpuFirmwareFormat::QualcommCdspMbn,
    regs: QCOM_NSP_REGS,
};

/// Static registry of all built-in NPU silicon descriptors.
pub const NPU_REGISTRY: &[&NpuChipDescriptor] = &[
    &AMD_XDNA2_STRIX_HALO,
    &APPLE_M5_MAX_ANE,
    &QCOM_HEXAGON_V79_SM8750,
    &QCOM_HEXAGON_V73_SM7635,
];

/// Returns the complete static NPU chip descriptor registry.
pub const fn registry() -> &'static [&'static NpuChipDescriptor] {
    NPU_REGISTRY
}

/// Looks up an NPU descriptor by canonical name or ISA name.
pub fn lookup_by_name(name: &str) -> Option<&'static NpuChipDescriptor> {
    for &desc in NPU_REGISTRY {
        if desc.name == name || desc.isa_name == name {
            return Some(desc);
        }
    }
    None
}

/// Looks up a PCIe NPU descriptor by `(vendor_id, device_id)`.
pub fn lookup_pci(vendor: u16, device: u16) -> Option<&'static NpuChipDescriptor> {
    if vendor == 0 || device == 0 {
        return None;
    }
    for &desc in NPU_REGISTRY {
        if desc.pci_vendor == vendor && desc.pci_device == device {
            return Some(desc);
        }
    }
    None
}
