//! Declarative Qualcomm Adreno 8xx (Gen8) GPU silicon descriptors (`Adreno8xxDescriptor`).
//!
//! Covers both Motorola Edge 70 Fusion (`SM7635` Adreno 810) and Samsung Galaxy S25 Ultra
//! (`SM-S938W` / `SM-S938B`, Snapdragon 8 Elite `SM8750-AC` Adreno 830) over the exact same
//! shared GMU / CP / SMMU / PM4 ring engine.

use crate::code_object::{A810_ALU_COUNT, A810_ARCH_ID, A830_ALU_COUNT, A830_ARCH_ID};
use crate::gmu::{
    ADRENO_810_OPP_TABLE, ADRENO_830_OPP_TABLE, AdrenoOppLevel, KGSL_3D0_PHYS_BASE,
};
use crate::smmu::KGSL_SMMU_PHYS_BASE;

/// Declarative silicon descriptor for a Qualcomm Adreno 8xx (Gen8) GPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adreno8xxDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub isa_name: &'static str,
    pub soc_name: &'static str,
    pub target_device: &'static str,
    pub arch_id: u32,
    pub slice_count: u8,
    pub sp_count: u8,
    pub alu_count: u32,
    pub max_freq_mhz: u32,
    pub hw_ray_tracing: bool,
    pub kgsl_phys_base: u64,
    pub smmu_phys_base: u64,
    pub max_queues: u16,
    pub sqe_firmware_path: &'static str,
    pub opp_table: &'static [AdrenoOppLevel],
}

/// Qualcomm Adreno 810 (Motorola Edge 70 Fusion `SM7635` / `volcano`, 2-slice, 4 SP, 1050 MHz).
pub const ADRENO_810_DESC: Adreno8xxDescriptor = Adreno8xxDescriptor {
    name: "adreno-810",
    vendor: "Qualcomm",
    isa_name: "adreno_810",
    soc_name: "SM7635",
    target_device: "Motorola Edge 70 Fusion",
    arch_id: A810_ARCH_ID,
    slice_count: 2,
    sp_count: 4,
    alu_count: A810_ALU_COUNT,
    max_freq_mhz: 1050,
    hw_ray_tracing: false,
    kgsl_phys_base: KGSL_3D0_PHYS_BASE,
    smmu_phys_base: KGSL_SMMU_PHYS_BASE,
    max_queues: 8,
    sqe_firmware_path: "firmware/qcom/a810_sqe.fw",
    opp_table: &ADRENO_810_OPP_TABLE,
};

/// Qualcomm Adreno 830 (Samsung Galaxy S25 Ultra `SM-S938W` / `SM-S938B`, Snapdragon 8 Elite
/// `SM8750-AC`, 3-slice, 12 SP, 1200 MHz, hardware ray tracing).
pub const ADRENO_830_DESC: Adreno8xxDescriptor = Adreno8xxDescriptor {
    name: "adreno-830",
    vendor: "Qualcomm",
    isa_name: "adreno_830",
    soc_name: "SM8750-AC",
    target_device: "Samsung Galaxy S25 Ultra (SM-S938W/SM-S938B)",
    arch_id: A830_ARCH_ID,
    slice_count: 3,
    sp_count: 12,
    alu_count: A830_ALU_COUNT,
    max_freq_mhz: 1200,
    hw_ray_tracing: true,
    kgsl_phys_base: KGSL_3D0_PHYS_BASE,
    smmu_phys_base: KGSL_SMMU_PHYS_BASE,
    max_queues: 8,
    sqe_firmware_path: "firmware/qcom/a830_sqe.fw",
    opp_table: &ADRENO_830_OPP_TABLE,
};

/// Static registry of all supported Qualcomm Adreno 8xx GPU descriptors.
pub const ADRENO_8XX_REGISTRY: &[&Adreno8xxDescriptor] = &[&ADRENO_810_DESC, &ADRENO_830_DESC];

/// Looks up an Adreno 8xx descriptor by canonical name (`"adreno-830"`) or ISA name (`"adreno_830"`).
pub fn lookup_adreno_descriptor(name: &str) -> Option<&'static Adreno8xxDescriptor> {
    for &desc in ADRENO_8XX_REGISTRY {
        if desc.name == name || desc.isa_name == name {
            return Some(desc);
        }
    }
    None
}
