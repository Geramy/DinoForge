use crate::macos::AppleSiliconGen;
use crate::pci::{PciProbeDevice, classify_pci_device};
use anyhow::Result;
use forge_manifest::{
    ArchKind, BootSection, CpuSection, CpuTopologySection, DriversSection, FingerprintModeCfg,
    FixedDriver, FormFactorCfg, HotplugDrivers, LoomSection, LoomTarget, MachineManifest,
    MachineSection, MemorySection, NetworkSection, PcieSection, SUPPORTED_SCHEMA_VERSION,
    StorageSection,
};
use std::collections::{BTreeMap, BTreeSet};

/// Decoded host hardware snapshot from Linux sysfs/procfs or macOS sysctl/ioreg/system_profiler.
#[derive(Debug, Clone, Default)]
pub struct HostHardwareSummary {
    pub cpu_brand: String,
    pub total_cores: usize,
    pub perf_cores: Option<usize>,
    pub eff_cores: Option<usize>,
    pub total_ram_bytes: Option<u64>,
    pub page_size: usize,
    pub numa_nodes: usize,
    pub has_acpi: bool,
    pub dmi_vendor: Option<String>,
    pub dmi_product: Option<String>,
    pub apple_silicon_gen: Option<AppleSiliconGen>,
    pub apple_gpu_cores: Option<u32>,
    pub apple_has_n1_wifi: bool,
    pub has_nvme: bool,
    pub has_wifi: bool,
    pub has_ethernet: bool,
    pub pci_devices: Vec<PciProbeDevice>,
}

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

    // AMD ACPI SMU / Embedded Controller for power & thermal telemetry
    if hw.has_acpi && is_amd_cpu {
        fixed.push(FixedDriver {
            name: "power0".into(),
            driver: "amd-smu-ec".into(),
            bus: "acpi".into(),
            ..Default::default()
        });
    }

    // Apple Silicon SoC devices discovered via sysctl / ioreg / ADT / system_profiler
    if let Some(apple_gen) = hw.apple_silicon_gen {
        append_apple_soc_drivers(
            apple_gen,
            hw,
            &mut fixed,
            &mut loom_targets,
            &mut hotplug_classes,
        );
    }

    // Always append CPU target for Loom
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

    // Partition kernel vs user cores (use real E-cores for kernel on Apple Silicon when known!)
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

fn collect_pci_drivers(
    pci_devices: &[PciProbeDevice],
    fixed: &mut Vec<FixedDriver>,
    loom_targets: &mut Vec<LoomTarget>,
    hotplug_classes: &mut BTreeSet<String>,
) {
    let mut counters: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut pci_sorted = pci_devices.to_vec();
    pci_sorted.sort_by(|a, b| a.bdf.cmp(&b.bdf));

    for dev in &pci_sorted {
        let Some(cls) = classify_pci_device(dev) else {
            continue;
        };
        let idx = *counters.entry(cls.name_prefix).or_insert(0);
        *counters.get_mut(cls.name_prefix).unwrap() += 1;

        let name = format!("{}{}", cls.name_prefix, idx);
        let mount = cls.mount_prefix.map(|p| format!("{p}{idx}"));
        let iface = cls.iface_prefix.map(|p| format!("{p}{idx}"));
        let max_rebar_mib = if cls.name_prefix == "gpu" {
            dev.max_bar_mib.filter(|&m| m >= 256)
        } else {
            None
        };

        if cls.driver == "usb4" {
            hotplug_classes.insert("usb4-v2".into());
            hotplug_classes.insert("thunderbolt-5".into());
        }

        if let Some((kind, isa)) = cls.loom_target {
            loom_targets.push(LoomTarget {
                name: name.clone(),
                kind: kind.into(),
                isa: isa.into(),
            });
        }

        let opt_bdf = if dev.bdf.is_empty() {
            None
        } else {
            Some(dev.bdf.clone())
        };

        fixed.push(FixedDriver {
            name,
            driver: cls.driver.into(),
            bus: "pci".into(),
            base: dev.bar0_phys,
            irq: dev.irq,
            bdf: opt_bdf.clone(),
            pci_vendor: Some(dev.vendor_id),
            pci_device: Some(dev.device_id),
            firmware: None,
            pci_bdf: opt_bdf.clone(),
            vendor_id: Some(dev.vendor_id),
            device_id: Some(dev.device_id),
            max_rebar_mib,
            mount,
            iface,
        });

        // Strix Halo / RDNA 3.5+ GPUs host an integrated DCN 3.5 display engine on the same PCIe function
        if dev.base_class() == 0x03
            && matches!(
                cls.driver,
                "amdgpu-gfx1151" | "amdgpu-gfx1150" | "amdgpu-gfx1201"
            )
        {
            let disp_idx = *counters.entry("display").or_insert(0);
            *counters.get_mut("display").unwrap() += 1;
            fixed.push(FixedDriver {
                name: format!("display{disp_idx}"),
                driver: "amd-dcn35".into(),
                bus: "pci".into(),
                base: dev.bar0_phys,
                irq: dev.irq,
                bdf: opt_bdf.clone(),
                pci_vendor: Some(dev.vendor_id),
                pci_device: Some(dev.device_id),
                firmware: None,
                pci_bdf: opt_bdf,
                vendor_id: Some(dev.vendor_id),
                device_id: Some(dev.device_id),
                max_rebar_mib: None,
                mount: None,
                iface: None,
            });
        }
    }
}

fn append_apple_soc_drivers(
    apple_gen: AppleSiliconGen,
    hw: &HostHardwareSummary,
    fixed: &mut Vec<FixedDriver>,
    loom_targets: &mut Vec<LoomTarget>,
    hotplug_classes: &mut BTreeSet<String>,
) {
    let wifi_driver = if matches!(apple_gen, AppleSiliconGen::M5) || hw.apple_has_n1_wifi {
        "apple-n1"
    } else {
        "wifi-universal"
    };

    fixed.push(FixedDriver {
        name: "gpu0".into(),
        driver: "apple-m5-gpu".into(),
        bus: "soc".into(),
        max_rebar_mib: hw.total_ram_bytes.map(|b| b / (1024 * 1024)),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "npu0".into(),
        driver: "apple-ane".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "sec0".into(),
        driver: "apple-sep".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "storage0".into(),
        driver: "apple-ans2".into(),
        bus: "soc".into(),
        mount: Some("/".into()),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "wifi0".into(),
        driver: wifi_driver.into(),
        bus: "soc".into(),
        iface: Some("wlan0".into()),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "display0".into(),
        driver: "apple-dcp".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "audio0".into(),
        driver: "apple-mca".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "power0".into(),
        driver: "apple-smc".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "hid0".into(),
        driver: "apple-spi-hid".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "cam0".into(),
        driver: "apple-isp".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "fp0".into(),
        driver: "apple-touch-id".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "usb4_0".into(),
        driver: "usb4".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    if hw.has_ethernet {
        fixed.push(FixedDriver {
            name: "net0".into(),
            driver: "eth-universal".into(),
            bus: "pci".into(),
            iface: Some("eth0".into()),
            ..Default::default()
        });
    }
    loom_targets.push(LoomTarget {
        name: "gpu0".into(),
        kind: "gpu".into(),
        isa: apple_gen.gpu_isa().into(),
    });
    loom_targets.push(LoomTarget {
        name: "npu0".into(),
        kind: "npu".into(),
        isa: "apple-ane".into(),
    });
    hotplug_classes.insert("usb4-v2".into());
    hotplug_classes.insert("thunderbolt-5".into());
}

/// Maps host architecture, CPU brand string, and optional Apple Silicon generation to an LLVM `-C target-cpu` value.
pub fn detect_target_cpu(
    arch: ArchKind,
    brand: &str,
    apple_gen: Option<AppleSiliconGen>,
) -> String {
    if let Some(silicon_gen) = apple_gen {
        return silicon_gen.target_cpu().to_string();
    }
    let low = brand.to_ascii_lowercase();
    match arch {
        ArchKind::X86_64 => {
            if low.contains("ai max")
                || low.contains("ryzen ai 3")
                || low.contains("strix")
                || low.contains("ryzen 9 9")
                || low.contains("ryzen 7 9")
                || low.contains("epyc 9")
                || low.contains("znver5")
            {
                "znver5".to_string()
            } else if low.contains("ryzen 9 7")
                || low.contains("ryzen 7 7")
                || low.contains("znver4")
            {
                "znver4".to_string()
            } else if low.contains("ryzen") {
                "znver3".to_string()
            } else {
                "x86-64-v3".to_string()
            }
        }
        ArchKind::Aarch64 => "cortex-a72".to_string(),
        ArchKind::Riscv64 => "generic-rv64".to_string(),
    }
}

fn sanitize_id(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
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
