//! Declarative Apple Silicon GPU SKU descriptors (M5 Max 32-core & 40-core Fusion Architecture).

use crate::isa::M5_SIMDGROUP_WIDTH;
use kernel_driver_kit::accel_crtp::{AccelInfo, AccelKind};

/// Declarative Apple Silicon GPU SKU descriptor (M5 Max 32-core & 40-core Fusion Architecture).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleGpuSkuDescriptor {
    pub sku_name: &'static str,
    pub isa_name: &'static str,
    pub gpu_cores: u32,
    /// Dedicated per-core GPU Neural Accelerator count (1 matrix neural accelerator per GPU core).
    pub neural_accelerators: u32,
    pub per_core_neural_accelerators: bool,
    /// Unified LPDDR5X fabric bandwidth in GB/s (460 GB/s for 32-core, 614 GB/s for 40-core).
    pub memory_bandwidth_gbps: u32,
    pub memory_bus_width_bits: u16,
    pub max_unified_memory_bytes: u64,
    /// Apple Fusion Architecture multi-die SoIC interposer metadata.
    pub fusion_architecture: bool,
    pub die_count: u8,
    pub cores_per_die: u32,
    pub inter_die_coherent: bool,
    /// Hardware feature capability flags.
    pub hw_ray_tracing: bool,
    pub dynamic_caching_gen2: bool,
    pub mesh_shading: bool,
    pub simdgroup_width: u16,
    pub max_queues: u16,
}

impl AppleGpuSkuDescriptor {
    /// Apple M5 Max 32-core GPU (460 GB/s unified LPDDR5X, 32 per-core GPU Neural Accelerators,
    /// dual-die Fusion Architecture 2×16 cores, hardware ray tracing & 2nd-gen dynamic caching).
    pub const M5_MAX_32CORE: Self = Self {
        sku_name: "Apple M5 Max (32-Core GPU)",
        isa_name: "apple-m5-max-gpu",
        gpu_cores: 32,
        neural_accelerators: 32,
        per_core_neural_accelerators: true,
        memory_bandwidth_gbps: 460,
        memory_bus_width_bits: 384,
        max_unified_memory_bytes: 96 * 1024 * 1024 * 1024,
        fusion_architecture: true,
        die_count: 2,
        cores_per_die: 16,
        inter_die_coherent: true,
        hw_ray_tracing: true,
        dynamic_caching_gen2: true,
        mesh_shading: true,
        simdgroup_width: M5_SIMDGROUP_WIDTH,
        max_queues: 16,
    };

    /// Apple M5 Max 40-core GPU (614 GB/s unified LPDDR5X, 40 per-core GPU Neural Accelerators,
    /// dual-die Fusion Architecture 2×20 cores, hardware ray tracing & 2nd-gen dynamic caching).
    pub const M5_MAX_40CORE: Self = Self {
        sku_name: "Apple M5 Max (40-Core GPU)",
        isa_name: "apple-m5-max-gpu",
        gpu_cores: 40,
        neural_accelerators: 40,
        per_core_neural_accelerators: true,
        memory_bandwidth_gbps: 614,
        memory_bus_width_bits: 512,
        max_unified_memory_bytes: 128 * 1024 * 1024 * 1024,
        fusion_architecture: true,
        die_count: 2,
        cores_per_die: 20,
        inter_die_coherent: true,
        hw_ray_tracing: true,
        dynamic_caching_gen2: true,
        mesh_shading: true,
        simdgroup_width: M5_SIMDGROUP_WIDTH,
        max_queues: 16,
    };

    /// Resolves a known M5 Max SKU descriptor from a probed GPU core count (`32` or `40`).
    pub const fn from_gpu_cores(gpu_cores: u32) -> Option<Self> {
        match gpu_cores {
            32 => Some(Self::M5_MAX_32CORE),
            40 => Some(Self::M5_MAX_40CORE),
            _ => None,
        }
    }

    /// Returns total concurrent SIMD execution lanes (`gpu_cores * simdgroup_width`).
    pub const fn total_simd_lanes(&self) -> u32 {
        self.gpu_cores * (self.simdgroup_width as u32)
    }

    /// Validates internal Fusion Architecture multi-die and Neural Accelerator invariants.
    pub const fn is_valid(&self) -> bool {
        self.gpu_cores > 0
            && self.die_count > 0
            && (self.cores_per_die * (self.die_count as u32) == self.gpu_cores)
            && (!self.per_core_neural_accelerators || self.neural_accelerators == self.gpu_cores)
            && self.memory_bandwidth_gbps > 0
    }

    /// Converts this SKU descriptor into a CRTP `AccelInfo` report for `unified_ram_bytes`.
    pub const fn to_accel_info(&self, unified_ram_bytes: u64) -> AccelInfo {
        AccelInfo {
            vendor: "Apple",
            isa_name: self.isa_name,
            kind: AccelKind::Gpu,
            vram_bytes: unified_ram_bytes,
            unified_memory: true,
            compute_units: self.gpu_cores,
            max_queues: self.max_queues,
            rebar_supported: false, // Unified LPDDR5X fabric — zero BAR copy needed
        }
    }
}

pub const M5_MAX_32CORE_SKU: AppleGpuSkuDescriptor = AppleGpuSkuDescriptor::M5_MAX_32CORE;
pub const M5_MAX_40CORE_SKU: AppleGpuSkuDescriptor = AppleGpuSkuDescriptor::M5_MAX_40CORE;
