//! Host hardware discovery and manifest synthesis for Linux and macOS targets.

pub mod cache;
pub mod linux;
pub mod macos;
pub mod manifest_gen;
pub mod pci;

pub use cache::{probe_or_load_cached_manifest, save_cached_manifest};
pub use linux::{count_numa_nodes_in_dir, parse_meminfo_bytes, probe_linux_hardware};
pub use macos::{
    AppleSiliconGen, IoregSummary, parse_ioreg_platform_devices, parse_macos_apple_generation,
    parse_spdisplays_gpu_cores, parse_spnvme_has_nvme, probe_macos_hardware,
};
pub use manifest_gen::{
    HostHardwareSummary, build_manifest_from_summary, compute_fingerprint, detect_target_cpu,
};
pub use pci::{
    ClassifiedPciDevice, PciProbeDevice, classify_pci_device, parse_pci_resource_bar0_phys,
    parse_pci_resource_max_bar_mib, scan_pci_sysfs_dir,
};

use anyhow::Result;
use forge_manifest::{ArchKind, MachineManifest};
use std::path::Path;

/// Probes host hardware or loads an explicit target profile manifest.
pub fn probe_from_profile(profile_path: &Path) -> Result<MachineManifest> {
    MachineManifest::load(profile_path)
}

/// Probes the current host machine (real Linux sysfs/procfs or macOS sysctl/ioreg/system_profiler)
/// and produces a deterministic `MachineManifest` with a computed `relaxed` BLAKE3 fingerprint.
pub fn probe_host_manifest() -> Result<MachineManifest> {
    let arch = match std::env::consts::ARCH {
        "aarch64" => ArchKind::Aarch64,
        "riscv64" => ArchKind::Riscv64,
        _ => ArchKind::X86_64,
    };

    let hw = if cfg!(target_os = "macos") {
        probe_macos_hardware()
    } else if cfg!(target_os = "linux") {
        probe_linux_hardware()
    } else {
        HostHardwareSummary {
            cpu_brand: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            total_cores: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4),
            page_size: 4096,
            numa_nodes: 1,
            has_acpi: arch == ArchKind::X86_64,
            ..Default::default()
        }
    };

    build_manifest_from_summary(arch, &hw)
}

/// Alias for [`probe_host_manifest`] kept for backwards compatibility.
pub fn probe_current_host() -> Result<MachineManifest> {
    probe_host_manifest()
}
