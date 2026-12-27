use forge_manifest::{ArchKind, FormFactorCfg, MachineManifest};
use forge_probe::{
    AppleSiliconGen, HostHardwareSummary, PciProbeDevice, build_manifest_from_summary,
    classify_pci_device, compute_fingerprint, parse_ioreg_platform_devices,
    parse_macos_apple_generation, parse_meminfo_bytes, parse_spdisplays_gpu_cores,
    parse_spnvme_has_nvme, probe_current_host, probe_or_load_cached_manifest, save_cached_manifest,
    scan_pci_sysfs_dir,
};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinoforge_probe_test_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

#[test]
fn probes_current_host_manifest() {
    let m = probe_current_host().expect("host probe should produce valid manifest");
    assert_eq!(m.schema_version, 1);
    assert!(m.cpu.cores >= 1);
    assert_eq!(m.machine.fingerprint_blake3.len(), 64);
    assert_eq!(
        m.machine.fingerprint_blake3,
        hex_encode(&m.compute_relaxed_fingerprint())
    );
}

#[test]
fn classifies_strix_halo_e810_connectx5_mt7925_nvme_and_usb() {
    // AMD Strix Halo 1002:1586 (Display controller 030000)
    let strix = PciProbeDevice {
        bdf: "0000:c4:00.0".into(),
        vendor_id: 0x1002,
        device_id: 0x1586,
        class_code: 0x030000,
        bar0_phys: Some(0x0000_00fc_0000_0000),
        irq: Some(58),
        max_bar_mib: Some(65536),
    };
    let cls = classify_pci_device(&strix).expect("strix halo must classify");
    assert_eq!(cls.driver, "amdgpu-gfx1151");
    assert_eq!(cls.loom_target, Some(("gpu", "gfx1151")));

    // Intel E810 8086:1592 (Ethernet 020000)
    let e810 = PciProbeDevice {
        bdf: "0000:01:00.0".into(),
        vendor_id: 0x8086,
        device_id: 0x1592,
        class_code: 0x020000,
        max_bar_mib: Some(32),
        ..Default::default()
    };
    let cls = classify_pci_device(&e810).expect("E810 must classify");
    assert_eq!(cls.driver, "eth-universal");
    assert_eq!(cls.iface_prefix, Some("eth"));

    // Mellanox ConnectX-5 15b3:1017 (Ethernet 020000)
    let cx5 = PciProbeDevice {
        bdf: "0000:02:00.0".into(),
        vendor_id: 0x15B3,
        device_id: 0x1017,
        class_code: 0x020000,
        max_bar_mib: Some(32),
        ..Default::default()
    };
    let cls = classify_pci_device(&cx5).expect("ConnectX-5 must classify");
    assert_eq!(cls.driver, "eth-universal");

    // MediaTek MT7925 14c3:7925 (Wi-Fi 028000)
    let mt7925 = PciProbeDevice {
        bdf: "0000:03:00.0".into(),
        vendor_id: 0x14C3,
        device_id: 0x7925,
        class_code: 0x028000,
        max_bar_mib: Some(2),
        ..Default::default()
    };
    let cls = classify_pci_device(&mt7925).expect("MT7925 must classify");
    assert_eq!(cls.driver, "wifi-universal");
    assert_eq!(cls.iface_prefix, Some("wlan"));

    // NVMe Controller (class 010802)
    let nvme = PciProbeDevice {
        bdf: "0000:04:00.0".into(),
        vendor_id: 0x144D,
        device_id: 0xA80C,
        class_code: 0x010802,
        ..Default::default()
    };
    let cls = classify_pci_device(&nvme).expect("NVMe 010802 must classify");
    assert_eq!(cls.driver, "nvme");
    assert_eq!(cls.mount_prefix, Some("/volumes/nvme"));

    // Intel e1000e 8086:10d3
    let e1000e = PciProbeDevice {
        bdf: "0000:05:00.0".into(),
        vendor_id: 0x8086,
        device_id: 0x10D3,
        class_code: 0x020000,
        ..Default::default()
    };
    assert_eq!(classify_pci_device(&e1000e).unwrap().driver, "e1000e");

    // USB xHCI 0c0330 and USB4 0c0340
    let xhci = PciProbeDevice {
        bdf: "0000:06:00.0".into(),
        vendor_id: 0x1022,
        device_id: 0x15E0,
        class_code: 0x0C0330,
        ..Default::default()
    };
    assert_eq!(classify_pci_device(&xhci).unwrap().driver, "usb-xhci");

    let usb4 = PciProbeDevice {
        bdf: "0000:06:00.1".into(),
        vendor_id: 0x1022,
        device_id: 0x15E1,
        class_code: 0x0C0340,
        ..Default::default()
    };
    assert_eq!(classify_pci_device(&usb4).unwrap().driver, "usb4");

    // CDNA 4 MI350X 1002:75a0 (Processing accelerator 120000)
    let cdna4 = PciProbeDevice {
        bdf: "0000:81:00.0".into(),
        vendor_id: 0x1002,
        device_id: 0x75A0,
        class_code: 0x120000,
        max_bar_mib: Some(262144),
        ..Default::default()
    };
    let cls = classify_pci_device(&cdna4).expect("CDNA4 must classify");
    assert_eq!(cls.driver, "amdgpu-gfx950");
    assert_eq!(cls.loom_target, Some(("gpu", "gfx950")));

    // AMD ACP v6.x (1022:15e2, class 048000)
    let acp = PciProbeDevice {
        bdf: "0000:c3:00.5".into(),
        vendor_id: 0x1022,
        device_id: 0x15E2,
        class_code: 0x048000,
        ..Default::default()
    };
    let cls = classify_pci_device(&acp).expect("AMD ACP v6 must classify");
    assert_eq!(cls.driver, "amd-acp-v6");
    assert_eq!(cls.name_prefix, "audio");

    // HD Audio controller (040300, any vendor — e.g. Realtek/NVIDIA/Intel/AMD)
    let hda = PciProbeDevice {
        bdf: "0000:c3:00.6".into(),
        vendor_id: 0x10DE,
        device_id: 0x22BE,
        class_code: 0x040300,
        ..Default::default()
    };
    let cls = classify_pci_device(&hda).expect("HD Audio 04:03 must classify");
    assert_eq!(cls.driver, "intel-hda");
    assert_eq!(cls.name_prefix, "audio");

    // AMD PSP / CCP (1022:*, class 108000)
    let psp = PciProbeDevice {
        bdf: "0000:c3:00.2".into(),
        vendor_id: 0x1022,
        device_id: 0x17E0,
        class_code: 0x108000,
        ..Default::default()
    };
    let cls = classify_pci_device(&psp).expect("AMD PSP 10:80 must classify");
    assert_eq!(cls.driver, "amd-psp");
    assert_eq!(cls.name_prefix, "sec");

    // AMD XDNA2 NPU (1022:17f0, class 118000)
    let npu = PciProbeDevice {
        bdf: "0000:c5:00.1".into(),
        vendor_id: 0x1022,
        device_id: 0x17F0,
        class_code: 0x118000,
        ..Default::default()
    };
    let cls = classify_pci_device(&npu).expect("AMD XDNA2 must classify");
    assert_eq!(cls.driver, "amd-xdna2");
    assert_eq!(cls.name_prefix, "npu");
    assert_eq!(cls.loom_target, Some(("npu", "amd-xdna2")));
}

#[test]
fn fingerprint_matches_forge_manifest_100_percent() {
    let hw = HostHardwareSummary {
        cpu_brand: "AMD Ryzen AI Max+ 395".into(),
        total_cores: 32,
        page_size: 4096,
        numa_nodes: 2,
        has_acpi: true,
        pci_devices: vec![
            PciProbeDevice {
                bdf: "0000:c4:00.0".into(),
                vendor_id: 0x1002,
                device_id: 0x1586,
                class_code: 0x030000,
                bar0_phys: Some(0x0000_00fc_0000_0000),
                irq: Some(58),
                max_bar_mib: Some(65536),
            },
            PciProbeDevice {
                bdf: "0000:01:00.0".into(),
                vendor_id: 0x8086,
                device_id: 0x1592,
                class_code: 0x020000,
                bar0_phys: Some(0xfc80_0000),
                irq: Some(24),
                max_bar_mib: Some(32),
            },
            PciProbeDevice {
                bdf: "0000:02:00.0".into(),
                vendor_id: 0x144D,
                device_id: 0xA80C,
                class_code: 0x010802,
                bar0_phys: Some(0xfc90_0000),
                irq: Some(31),
                max_bar_mib: None,
            },
        ],
        ..Default::default()
    };

    let manifest = build_manifest_from_summary(ArchKind::X86_64, &hw).unwrap();
    assert_eq!(manifest.machine.target_cpu, "znver5");
    assert_eq!(manifest.memory.numa_nodes, 2);

    let mut sorted_ids = vec![(0x1002, 0x1586), (0x8086, 0x1592), (0x144D, 0xA80C)];
    sorted_ids.sort_unstable();
    let probe_fp = compute_fingerprint(
        manifest.machine.arch.as_str(),
        &manifest.machine.target_cpu,
        &sorted_ids,
    );
    let manifest_fp = manifest.compute_relaxed_fingerprint();
    assert_eq!(
        probe_fp, manifest_fp,
        "forge/probe::compute_fingerprint MUST match forge/manifest::compute_relaxed_fingerprint"
    );
    assert_eq!(manifest.machine.fingerprint_blake3, hex_encode(&probe_fp));
}

#[test]
fn synthetic_amd_strix_halo_395_auto_detects_all_subsystems_with_real_resources() {
    let hw = HostHardwareSummary {
        cpu_brand: "AMD Ryzen AI Max+ PRO 395 w/ Radeon 8060S".into(),
        total_cores: 32,
        page_size: 4096,
        numa_nodes: 1,
        has_acpi: true,
        dmi_product: Some("Strix Halo Reference Workstation".into()),
        pci_devices: vec![
            PciProbeDevice {
                bdf: "0000:01:00.0".into(),
                vendor_id: 0x144D,
                device_id: 0xA80C,
                class_code: 0x010802,
                bar0_phys: Some(0xfc90_0000),
                irq: Some(31),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:02:00.0".into(),
                vendor_id: 0x14C3,
                device_id: 0x7925,
                class_code: 0x028000,
                bar0_phys: Some(0xfca0_0000),
                irq: Some(36),
                max_bar_mib: Some(2),
            },
            PciProbeDevice {
                bdf: "0000:03:00.0".into(),
                vendor_id: 0x10EC,
                device_id: 0x8126,
                class_code: 0x020000,
                bar0_phys: Some(0xfcb0_0000),
                irq: Some(38),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:c3:00.0".into(),
                vendor_id: 0x1002,
                device_id: 0x1586,
                class_code: 0x030000,
                bar0_phys: Some(0x0000_00fc_0000_0000),
                irq: Some(58),
                max_bar_mib: Some(65536),
            },
            PciProbeDevice {
                bdf: "0000:c3:00.2".into(),
                vendor_id: 0x1022,
                device_id: 0x17E0,
                class_code: 0x108000,
                bar0_phys: Some(0xfcd0_0000),
                irq: Some(44),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:c3:00.5".into(),
                vendor_id: 0x1022,
                device_id: 0x15E2,
                class_code: 0x048000,
                bar0_phys: Some(0xfce0_0000),
                irq: Some(47),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:c3:00.6".into(),
                vendor_id: 0x1022,
                device_id: 0x15E3,
                class_code: 0x040300,
                bar0_phys: Some(0xfce8_0000),
                irq: Some(48),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:c5:00.1".into(),
                vendor_id: 0x1022,
                device_id: 0x17F0,
                class_code: 0x118000,
                bar0_phys: Some(0xfcf0_0000),
                irq: Some(62),
                max_bar_mib: Some(16),
            },
            PciProbeDevice {
                bdf: "0000:c6:00.3".into(),
                vendor_id: 0x1022,
                device_id: 0x15E0,
                class_code: 0x0C0330,
                bar0_phys: Some(0xfd00_0000),
                irq: Some(66),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:c6:00.5".into(),
                vendor_id: 0x1022,
                device_id: 0x1668,
                class_code: 0x0C0340,
                bar0_phys: Some(0xfd10_0000),
                irq: Some(67),
                max_bar_mib: None,
            },
        ],
        ..Default::default()
    };

    let manifest = build_manifest_from_summary(ArchKind::X86_64, &hw)
        .expect("Strix Halo 395 synthetic probe must build valid manifest");
    assert_eq!(manifest.machine.arch, ArchKind::X86_64);
    assert_eq!(manifest.machine.target_cpu, "znver5");
    assert_eq!(manifest.machine.form_factor, FormFactorCfg::Desktop);
    assert_eq!(manifest.cpu.cores, 32);
    assert_eq!(manifest.cpu.iommu, "amd-vi");
    assert_eq!(manifest.boot.firmware_table, "acpi");

    let expected_pci: &[(&str, u64, u32, &str, u16, u16)] = &[
        (
            "amdgpu-gfx1151",
            0x0000_00fc_0000_0000,
            58,
            "0000:c3:00.0",
            0x1002,
            0x1586,
        ),
        (
            "amd-dcn35",
            0x0000_00fc_0000_0000,
            58,
            "0000:c3:00.0",
            0x1002,
            0x1586,
        ),
        ("amd-xdna2", 0xfcf0_0000, 62, "0000:c5:00.1", 0x1022, 0x17F0),
        (
            "amd-acp-v6",
            0xfce0_0000,
            47,
            "0000:c3:00.5",
            0x1022,
            0x15E2,
        ),
        ("intel-hda", 0xfce8_0000, 48, "0000:c3:00.6", 0x1022, 0x15E3),
        ("amd-psp", 0xfcd0_0000, 44, "0000:c3:00.2", 0x1022, 0x17E0),
        ("nvme", 0xfc90_0000, 31, "0000:01:00.0", 0x144D, 0xA80C),
        (
            "wifi-universal",
            0xfca0_0000,
            36,
            "0000:02:00.0",
            0x14C3,
            0x7925,
        ),
        (
            "eth-universal",
            0xfcb0_0000,
            38,
            "0000:03:00.0",
            0x10EC,
            0x8126,
        ),
        ("usb-xhci", 0xfd00_0000, 66, "0000:c6:00.3", 0x1022, 0x15E0),
        ("usb4", 0xfd10_0000, 67, "0000:c6:00.5", 0x1022, 0x1668),
    ];

    for &(driver, base, irq, bdf, vid, did) in expected_pci {
        let d = manifest
            .fixed_driver(driver)
            .unwrap_or_else(|| panic!("missing auto-detected driver '{driver}'"));
        assert_eq!(d.bus, "pci", "driver {driver} bus");
        assert_eq!(d.base, Some(base), "driver {driver} BAR0 base");
        assert_eq!(d.irq, Some(irq), "driver {driver} IRQ");
        assert_eq!(d.bdf.as_deref(), Some(bdf), "driver {driver} BDF");
        assert_eq!(d.pci_vendor, Some(vid), "driver {driver} pci_vendor");
        assert_eq!(d.pci_device, Some(did), "driver {driver} pci_device");
    }

    // Verify ACPI SMU/EC power/thermal auto-detection on AMD CPU
    let smu = manifest
        .fixed_driver("amd-smu-ec")
        .expect("amd-smu-ec must be emitted when has_acpi is true on AMD");
    assert_eq!(smu.bus, "acpi");

    // Verify Loom targets include both gfx1151 GPU and amd-xdna2 NPU
    assert!(
        manifest
            .loom
            .targets
            .iter()
            .any(|t| t.kind == "gpu" && t.isa == "gfx1151")
    );
    assert!(
        manifest
            .loom
            .targets
            .iter()
            .any(|t| t.kind == "npu" && t.isa == "amd-xdna2")
    );
}

#[test]
fn synthetic_apple_m5_max_probe_emits_18_cores_and_all_apple_silicon_leaves() {
    let hw = HostHardwareSummary {
        cpu_brand: "Apple M5 Max".into(),
        total_cores: 18,
        perf_cores: Some(12),
        eff_cores: Some(6),
        total_ram_bytes: Some(128u64 * 1024 * 1024 * 1024),
        page_size: 16384,
        numa_nodes: 1,
        has_acpi: false,
        dmi_vendor: Some("Apple".into()),
        dmi_product: Some("Apple M5 Max".into()),
        apple_silicon_gen: Some(AppleSiliconGen::M5),
        apple_gpu_cores: Some(40),
        apple_has_n1_wifi: true,
        has_nvme: true,
        has_wifi: true,
        has_ethernet: false,
        pci_devices: Vec::new(),
    };

    let manifest = build_manifest_from_summary(ArchKind::Aarch64, &hw)
        .expect("Apple M5 Max synthetic probe must build valid manifest");
    assert_eq!(manifest.machine.arch, ArchKind::Aarch64);
    assert_eq!(manifest.machine.form_factor, FormFactorCfg::Desktop);
    assert_eq!(manifest.cpu.cores, 18);
    assert_eq!(manifest.cpu.page_size, 16384);
    assert_eq!(manifest.cpu.cache_line_bytes, 128);
    assert_eq!(manifest.cpu.irq_chip, "apple-aic");
    assert_eq!(manifest.cpu.iommu, "apple-dart");
    assert_eq!(manifest.boot.firmware_table, "devicetree");

    for drv in [
        "apple-m5-gpu",
        "apple-ane",
        "apple-sep",
        "apple-ans2",
        "apple-n1",
        "apple-dcp",
        "apple-mca",
        "apple-smc",
        "apple-spi-hid",
        "apple-isp",
        "apple-touch-id",
        "usb4",
    ] {
        let entry = manifest
            .fixed_driver(drv)
            .unwrap_or_else(|| panic!("Apple M5 Max probe missing driver '{drv}'"));
        assert_eq!(
            entry.bus, "soc",
            "Apple SoC driver '{drv}' should use bus=soc"
        );
    }
    assert!(
        manifest
            .loom
            .targets
            .iter()
            .any(|t| t.kind == "gpu" && t.isa == "apple-m5-max-gpu")
    );
    assert!(
        manifest
            .loom
            .targets
            .iter()
            .any(|t| t.kind == "npu" && t.isa == "apple-ane")
    );

    // Verify older M4 without N1 falls back to wifi-universal
    let mut hw_m4 = hw;
    hw_m4.cpu_brand = "Apple M4 Pro".into();
    hw_m4.apple_silicon_gen = Some(AppleSiliconGen::M4);
    hw_m4.apple_has_n1_wifi = false;
    let m4 = build_manifest_from_summary(ArchKind::Aarch64, &hw_m4).unwrap();
    assert!(m4.has_fixed_driver("wifi-universal"));
    assert!(!m4.has_fixed_driver("apple-n1"));
}

#[test]
fn cached_manifest_round_trip_reuses_cache_and_honors_force_reprobe() {
    let tmp = unique_tmp_dir("cache_roundtrip");
    let cache_path = tmp.join("nested/cache/host-machine.toml");

    // 1. Save a synthetic Strix Halo descriptor directly to cache_path
    let synthetic_hw = HostHardwareSummary {
        cpu_brand: "AMD Ryzen AI Max+ PRO 395".into(),
        total_cores: 32,
        page_size: 4096,
        numa_nodes: 1,
        has_acpi: true,
        dmi_product: Some("strix-halo-cache-test".into()),
        pci_devices: vec![
            PciProbeDevice {
                bdf: "0000:c3:00.5".into(),
                vendor_id: 0x1022,
                device_id: 0x15E2,
                class_code: 0x048000,
                bar0_phys: Some(0xfce0_0000),
                irq: Some(47),
                max_bar_mib: None,
            },
            PciProbeDevice {
                bdf: "0000:c5:00.1".into(),
                vendor_id: 0x1022,
                device_id: 0x17F0,
                class_code: 0x118000,
                bar0_phys: Some(0xfcf0_0000),
                irq: Some(62),
                max_bar_mib: None,
            },
        ],
        ..Default::default()
    };
    let saved = build_manifest_from_summary(ArchKind::X86_64, &synthetic_hw).unwrap();
    save_cached_manifest(&saved, &cache_path).expect("save_cached_manifest must succeed");
    assert!(cache_path.exists());

    let raw_toml = std::fs::read_to_string(&cache_path).unwrap();
    assert!(raw_toml.starts_with("# DinoForgeOS Auto-Probed Hardware Descriptor Cache"));

    // 2. Loading with force_reprobe = false MUST return the exact cached descriptor without re-probing!
    let reloaded = probe_or_load_cached_manifest(&cache_path, false)
        .expect("probe_or_load_cached_manifest should load existing cache");
    assert_eq!(reloaded, saved);
    assert_eq!(reloaded.machine.id, "strix-halo-cache-test");
    let acp = reloaded.fixed_driver("amd-acp-v6").unwrap();
    assert_eq!(acp.base, Some(0xfce0_0000));
    assert_eq!(acp.irq, Some(47));
    assert_eq!(acp.bdf.as_deref(), Some("0000:c3:00.5"));

    // 3. Loading a brand-new cache path probes the live host and writes the cache file
    let live_cache_path = tmp.join("live/host.toml");
    assert!(!live_cache_path.exists());
    let probed = probe_or_load_cached_manifest(&live_cache_path, false)
        .expect("first call on missing cache should probe and save");
    assert!(live_cache_path.exists());
    let reloaded_live = probe_or_load_cached_manifest(&live_cache_path, false)
        .expect("second call should reload exact cached live manifest");
    assert_eq!(reloaded_live, probed);

    // 4. force_reprobe = true overwrites the synthetic cache with a fresh live host probe
    let refreshed = probe_or_load_cached_manifest(&cache_path, true)
        .expect("force_reprobe=true should re-probe and overwrite cache");
    assert_ne!(refreshed.machine.id, "strix-halo-cache-test");
    assert_eq!(MachineManifest::load(&cache_path).unwrap(), refreshed);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn scans_sysfs_pci_directory_meminfo_and_macos_profilers() {
    let tmp = unique_tmp_dir("sysfs");
    let dev0 = tmp.join("0000:03:00.0");
    std::fs::create_dir_all(&dev0).unwrap();
    std::fs::write(dev0.join("vendor"), "0x1002\n").unwrap();
    std::fs::write(dev0.join("device"), "0x1586\n").unwrap();
    std::fs::write(dev0.join("class"), "0x030000\n").unwrap();
    std::fs::write(dev0.join("irq"), "58\n").unwrap();
    // 16 GiB MMIO BAR0 (0x10_0000_0000 ..= 0x13_ffff_ffff)
    std::fs::write(
        dev0.join("resource"),
        "0x0000001000000000 0x00000013ffffffff 0x000000000014220c\n",
    )
    .unwrap();

    let scanned = scan_pci_sysfs_dir(&tmp);
    assert_eq!(scanned.len(), 1);
    assert_eq!(scanned[0].vendor_id, 0x1002);
    assert_eq!(scanned[0].device_id, 0x1586);
    assert_eq!(scanned[0].class_code, 0x030000);
    assert_eq!(scanned[0].bar0_phys, Some(0x0000_0010_0000_0000));
    assert_eq!(scanned[0].irq, Some(58));
    assert_eq!(scanned[0].max_bar_mib, Some(16384));

    // Meminfo parser
    let meminfo = "MemTotal:       131072000 kB\nMemFree:        64000000 kB\n";
    assert_eq!(parse_meminfo_bytes(meminfo), Some(131_072_000 * 1024));

    // macOS Apple Silicon parsers
    assert_eq!(
        parse_macos_apple_generation("Apple M5 Max"),
        Some(AppleSiliconGen::M5)
    );
    assert_eq!(
        parse_macos_apple_generation("Apple M3 Pro"),
        Some(AppleSiliconGen::M3)
    );
    assert_eq!(
        parse_spdisplays_gpu_cores(r#"{"SPDisplaysDataType":[{"sppci_cores":"40"}]}"#),
        Some(40)
    );
    assert!(parse_spnvme_has_nvme(
        r#"{"SPNVMeDataType":[{"_items":[{"bsd_name":"disk0"}]}]}"#
    ));
    let ioreg = parse_ioreg_platform_devices(
        "\"gpu-core-count\" = 40\n\"appleans2\" = <>\n\"wlan-chip\" = \"bcm43\"",
    );
    assert_eq!(ioreg.gpu_cores, Some(40));
    assert!(ioreg.has_nvme);
    assert!(ioreg.has_wifi);

    let _ = std::fs::remove_dir_all(&tmp);
}
