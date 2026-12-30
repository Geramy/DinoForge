//! Builds and validates `MachineManifest` from `HostHardwareSummary` + relaxed BLAKE3 fingerprint.

use super::drivers::{append_apple_soc_drivers, collect_pci_drivers};
use super::types::{HostHardwareSummary, detect_target_cpu, hex_encode, sanitize_id};
use crate::macos::AppleSiliconGen;
use anyhow::Result;
use forge_manifest::{
    ArchKind, BootSection, CpuSection, CpuTopologySection, DriversSection, FingerprintModeCfg,
    FixedDriver, FormFactorCfg, HotplugDrivers, LoomSection, LoomTarget, MachineManifest,
    MachineSection, MemorySection, NetworkSection, PcieSection, SUPPORTED_SCHEMA_VERSION,
    StorageSection,
};
use std::collections::BTreeSet;

/// Constructs a complete validated `MachineManifest` from a `HostHardwareSummary`.
pub fn build_manifest_from_summary(
    arch: ArchKind,
    hw: &HostHardwareSummary,
) -> Result<MachineManifest> {
    let is_apple = hw.apple_silicon_gen.is_some();
    let cores = if hw.total_cores > 0 {
        hw.total_cores
    } else if hw.apple_silicon_gen == Some(AppleSiliconGen::M5)
        && hw.cpu_brand.to_ascii_lowercase().contains("max")
    {
        18
    } else {
        1
    };
    let page_size = if hw.page_size.is_power_of_two() && hw.page_size >= 4096 {
        hw.page_size
    } else if is_apple {
        16384
    } else {
        4096
    };
    let cache_line = if is_apple { 128 } else { 64 };
    let target_cpu = detect_target_cpu(arch, &hw.cpu_brand, hw.apple_silicon_gen);
    let extra_target_features = if target_cpu == "znver5" {
        "+avx512f,+avx512vl,+avx512bw,+avx512dq,+vaes,+vpclmulqdq".to_string()
    } else {
        String::new()
    };

    let cpu_low = hw.cpu_brand.to_ascii_lowercase();
    let is_amd_cpu = arch == ArchKind::X86_64
        && (cpu_low.contains("amd")
            || cpu_low.contains("ryzen")
            || cpu_low.contains("epyc")
            || cpu_low.contains("threadripper")
            || target_cpu.starts_with("znver"));

    let irq_chip = match arch {
        ArchKind::X86_64 => "x2apic".to_string(),
        ArchKind::Aarch64 if is_apple => "apple-aic".to_string(),
        ArchKind::Aarch64 => "gicv3".to_string(),
        ArchKind::Riscv64 => "plic".to_string(),
    };
    let iommu = if is_apple {
        "apple-dart".to_string()
    } else if arch == ArchKind::X86_64 {
        if is_amd_cpu {
            "amd-vi".to_string()
        } else if cpu_low.contains("intel") {
            "intel-vtd".to_string()
        } else {
            "none".to_string()
        }
    } else {
        "none".to_string()
    };
    let fw_table = if hw.has_acpi {
        "acpi".to_string()
    } else {
        "devicetree".to_string()
    };

    let mut fixed = vec![FixedDriver {
        name: "gop0".into(),
        driver: "uefi-gop".into(),
        bus: "firmware".into(),
        ..Default::default()
    }];
    let mut loom_targets: Vec<LoomTarget> = Vec::new();
    let mut hotplug_classes: BTreeSet<String> = [
        "uefi-gop",
        "usb-xhci",
        "usb-hid",
        "usb-mass-storage",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    collect_pci_drivers(&hw.pci_devices, &mut fixed, &mut loom_targets, &mut hotplug_classes);

    if hw.has_acpi && is_amd_cpu {
        fixed.push(FixedDriver {
            name: "power0".into(),
            driver: "amd-smu-ec".into(),
            bus: "acpi".into(),
            ..Default::default()
        });
    }

    if let Some(apple_gen) = hw.apple_silicon_gen {
        append_apple_soc_drivers(
            apple_gen,
            hw,
            &mut fixed,
            &mut loom_targets,
            &mut hotplug_classes,
        );
    }

    let cpu_isa = if is_apple {
        if hw.apple_silicon_gen == Some(AppleSiliconGen::M5) {
            "aarch64-apple-m5".to_string()
        } else {
            format!("aarch64-{}", target_cpu)
        }
    } else {
        format!("{}-{}", arch.as_str(), target_cpu)
    };
    loom_targets.push(LoomTarget {
        name: "cpu0".into(),
        kind: "cpu".into(),
        isa: cpu_isa,
    });

    let (kernel_cores, user_cores) = match (hw.perf_cores, hw.eff_cores) {
        (Some(p), Some(e)) if p > 0 && e > 0 && p + e <= cores => {
            let kern_n = e.min(4);
            let k: Vec<u32> = (0..kern_n as u32).collect();
            let u: Vec<u32> = (kern_n as u32..cores as u32).collect();
            (k, u)
        }
        _ => {
            let kern_n = (cores / 4).clamp(1, 4).min(cores);
            let k: Vec<u32> = (0..kern_n as u32).collect();
            let u: Vec<u32> = (kern_n as u32..cores as u32).collect();
            (k, u)
        }
    };

    let id_source = hw
        .dmi_product
        .as_deref()
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("to be filled by o.e.m."))
        .unwrap_or(&hw.cpu_brand);
    let fallback_id = if is_apple {
        "apple-silicon-host"
    } else {
        "dinoforge-host"
    };
    let id = sanitize_id(id_source, fallback_id);

    let mut manifest = MachineManifest {
        schema_version: SUPPORTED_SCHEMA_VERSION,
        machine: MachineSection {
            id,
            arch,
            target_cpu,
            form_factor: FormFactorCfg::Desktop,
            extra_target_features,
            fingerprint_mode: FingerprintModeCfg::Relaxed,
            fingerprint_blake3: String::new(),
        },
        cpu: CpuSection {
            cores,
            cache_line_bytes: cache_line,
            page_size,
            paging_levels: 4,
            hugepages: if page_size == 16384 {
                vec!["32m".into()]
            } else {
                vec!["2m".into(), "1g".into()]
            },
            timer: match arch {
                ArchKind::X86_64 => "tsc-deadline".into(),
                ArchKind::Aarch64 => "arm-generic".into(),
                ArchKind::Riscv64 => "sbi-timer".into(),
            },
            irq_chip,
            iommu,
            topology: CpuTopologySection {
                kernel_cores,
                user_cores,
                allow_exclusive_pinning: true,
            },
        },
        memory: MemorySection {
            numa_nodes: hw.numa_nodes.max(1),
            dma_coherent: true,
        },
        boot: BootSection {
            protocol: "uefi".into(),
            firmware_table: fw_table,
            console: vec!["gop".into()],
            ..Default::default()
        },
        pcie: PcieSection {
            rebar_sparse_aperture: true,
            virtual_mmio_bridge: true,
        },
        drivers: DriversSection {
            fixed,
            hotplug: HotplugDrivers {
                classes: hotplug_classes.into_iter().collect(),
            },
        },
        storage: StorageSection {
            root_fs: "dino-fs".into(),
            mount_read_only: false,
            format_on_mount_failure: true,
            nvme_per_core_queues: true,
        },
        network: NetworkSection {
            vpp_enabled: true,
            protocol_studio_enabled: true,
            hardware_offloads: vec!["checksum".into(), "tso".into(), "rss".into()],
        },
        loom: LoomSection {
            enabled: !loom_targets.is_empty(),
            toolchain_rev: "rocm-hrx-loom".into(),
            targets: loom_targets,
        },
    };

    let fp = manifest.compute_relaxed_fingerprint();
    manifest.machine.fingerprint_blake3 = hex_encode(&fp);
    manifest.validate()?;
    Ok(manifest)
}

/// Computes a deterministic relaxed hardware fingerprint using the exact `"dinoforge-fp-v1:"`
/// domain tag matching `forge_manifest::MachineManifest::compute_relaxed_fingerprint()`.
pub fn compute_fingerprint(
    arch: &str,
    target_cpu: &str,
    sorted_pci_vendor_device: &[(u16, u16)],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"dinoforge-fp-v1:");
    hasher.update(arch.as_bytes());
    hasher.update(b":");
    hasher.update(target_cpu.as_bytes());
    for &(vid, did) in sorted_pci_vendor_device {
        hasher.update(&vid.to_le_bytes());
        hasher.update(&did.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}
