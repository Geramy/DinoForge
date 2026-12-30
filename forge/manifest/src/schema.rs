pub use crate::boot::BootSection;
use crate::drivers::DriversSection;
use serde::{Deserialize, Serialize};

pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineManifest {
    pub schema_version: u32,
    pub machine: MachineSection,
    pub cpu: CpuSection,
    pub memory: MemorySection,
    pub boot: BootSection,
    #[serde(default)]
    pub pcie: PcieSection,
    #[serde(default)]
    pub drivers: DriversSection,
    #[serde(default)]
    pub storage: StorageSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub loom: LoomSection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineSection {
    pub id: String,
    pub arch: ArchKind,
    pub target_cpu: String,
    #[serde(default = "default_form_factor")]
    pub form_factor: FormFactorCfg,
    #[serde(default)]
    pub extra_target_features: String,
    #[serde(default = "default_fingerprint_mode")]
    pub fingerprint_mode: FingerprintModeCfg,
    #[serde(default)]
    pub fingerprint_blake3: String,
}

fn default_form_factor() -> FormFactorCfg {
    FormFactorCfg::Auto
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FormFactorCfg {
    Auto,
    Desktop,
    Tablet,
    Phone,
}

impl FormFactorCfg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Desktop => "desktop",
            Self::Tablet => "tablet",
            Self::Phone => "phone",
        }
    }
}

fn default_fingerprint_mode() -> FingerprintModeCfg {
    FingerprintModeCfg::Relaxed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchKind {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
    #[serde(rename = "riscv64")]
    Riscv64,
}

impl ArchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
        }
    }

    pub fn rust_kernel_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-none",
            Self::Aarch64 => "aarch64-unknown-none",
            Self::Riscv64 => "riscv64gc-unknown-none-elf",
        }
    }

    pub fn rust_uefi_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-uefi",
            Self::Aarch64 => "aarch64-unknown-uefi",
            Self::Riscv64 => "riscv64gc-unknown-uefi",
        }
    }

    pub fn efi_boot_filename(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
            Self::Riscv64 => "BOOTRISCV64.EFI",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FingerprintModeCfg {
    Off,
    Relaxed,
    Strict,
}

impl FingerprintModeCfg {
    pub fn abi_variant_expr(self) -> &'static str {
        match self {
            Self::Off => "runtime_abi::FingerprintMode::Off",
            Self::Relaxed => "runtime_abi::FingerprintMode::Relaxed",
            Self::Strict => "runtime_abi::FingerprintMode::Strict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuSection {
    pub cores: usize,
    pub cache_line_bytes: usize,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
    pub paging_levels: usize,
    #[serde(default)]
    pub hugepages: Vec<String>,
    pub timer: String,
    pub irq_chip: String,
    #[serde(default = "default_none")]
    pub iommu: String,
    #[serde(default)]
    pub topology: CpuTopologySection,
}

fn default_page_size() -> usize {
    4096
}

fn default_none() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTopologySection {
    #[serde(default)]
    pub kernel_cores: Vec<u32>,
    #[serde(default)]
    pub user_cores: Vec<u32>,
    #[serde(default = "default_true")]
    pub allow_exclusive_pinning: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySection {
    pub numa_nodes: usize,
    pub dma_coherent: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieSection {
    #[serde(default = "default_true")]
    pub rebar_sparse_aperture: bool,
    #[serde(default = "default_true")]
    pub virtual_mmio_bridge: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSection {
    #[serde(default = "default_root_fs")]
    pub root_fs: String,
    #[serde(default)]
    pub mount_read_only: bool,
    #[serde(default = "default_true")]
    pub format_on_mount_failure: bool,
    #[serde(default = "default_true")]
    pub nvme_per_core_queues: bool,
}

fn default_root_fs() -> String {
    "dino-fs".to_string()
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            root_fs: default_root_fs(),
            mount_read_only: false,
            format_on_mount_failure: true,
            nvme_per_core_queues: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default = "default_true")]
    pub vpp_enabled: bool,
    #[serde(default = "default_true")]
    pub protocol_studio_enabled: bool,
    #[serde(default)]
    pub hardware_offloads: Vec<String>,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            vpp_enabled: true,
            protocol_studio_enabled: true,
            hardware_offloads: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoomSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub toolchain_rev: String,
    #[serde(default)]
    pub targets: Vec<LoomTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoomTarget {
    pub name: String,
    pub kind: String,
    pub isa: String,
}
