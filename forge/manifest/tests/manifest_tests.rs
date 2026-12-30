use forge_manifest::{ArchKind, FixedDriver, FormFactorCfg, MachineManifest};
use std::path::Path;

#[test]
fn parses_reference_profiles() {
    let profiles_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../profiles");
    for name in [
        "qemu-x86_64.toml",
        "qemu-aarch64.toml",
        "qemu-riscv64.toml",
        "apple-m5-max.toml",
        "amd-strix-halo-395.toml",
        "moto-edge70-fusion.toml",
        "samsung-s25-ultra-sm-s938w.toml",
        "nintendo-switch-1.toml",
    ] {
        let m = MachineManifest::load(&profiles_dir.join(name))
            .unwrap_or_else(|e| panic!("failed to load {name}: {e:#}"));
        assert_eq!(m.schema_version, 1);
        assert!(m.cpu.cores >= 1);
    }

    let m5 = MachineManifest::load(&profiles_dir.join("apple-m5-max.toml")).unwrap();
    assert_eq!(m5.machine.form_factor, FormFactorCfg::Desktop);
    assert_eq!(m5.cpu.cores, 18);
    assert_eq!(m5.cpu.topology.kernel_cores, vec![0, 1, 2, 3]);
    assert_eq!(m5.cpu.topology.user_cores, (4..=17).collect::<Vec<u32>>());
    assert!(m5.has_fixed_driver("apple-ane"));
    assert!(m5.has_fixed_driver("apple-ans2"));
    assert!(m5.has_fixed_driver("apple-dcp"));
    assert!(m5.has_fixed_driver("apple-mca"));
    assert!(m5.has_fixed_driver("apple-smc"));
    assert!(m5.has_fixed_driver("apple-n1"));
    assert!(m5.has_fixed_driver("apple-spi-hid"));
    assert!(m5.has_fixed_driver("apple-isp"));
    assert!(m5.has_fixed_driver("apple-touch-id"));
    assert!(m5.has_fixed_driver("usb4"));

    let s25u =
        MachineManifest::load(&profiles_dir.join("samsung-s25-ultra-sm-s938w.toml")).unwrap();
    assert_eq!(s25u.machine.id, "samsung-s25-ultra-sm-s938w");
    assert_eq!(s25u.machine.arch, ArchKind::Aarch64);
    assert_eq!(s25u.machine.form_factor, FormFactorCfg::Phone);
    assert_eq!(s25u.cpu.cores, 8);
    assert!(s25u.has_fixed_driver("adreno830"));
    assert!(s25u.has_fixed_driver("qcom-hexagon-v79"));
    assert!(s25u.has_fixed_driver("samsung-s25-ultra-mdss"));
    assert!(s25u.has_fixed_driver("samsung-s25-ultra-camss"));
    assert!(s25u.has_fixed_driver("qcom-sm8750-lpass"));
    assert!(s25u.has_fixed_driver("qcom-sm8750-pmic"));
    assert!(s25u.has_fixed_driver("ufs4"));
    assert!(s25u.has_fixed_driver("wacom-spen"));
    assert!(s25u.has_fixed_driver("qcom-3d-sonic-gen2"));
    assert!(s25u.has_fixed_driver("qcom-wcn7851"));

    let sw1 = MachineManifest::load(&profiles_dir.join("nintendo-switch-1.toml")).unwrap();
    assert_eq!(sw1.machine.id, "nintendo-switch-1");
    assert_eq!(sw1.machine.arch, ArchKind::Aarch64);
    assert_eq!(sw1.machine.target_cpu, "cortex-a57");
    assert_eq!(sw1.machine.form_factor, FormFactorCfg::Tablet);
    assert_eq!(sw1.cpu.cores, 4);
    assert_eq!(sw1.cpu.irq_chip, "gicv2");
    assert_eq!(sw1.cpu.iommu, "none");
    assert_eq!(sw1.cpu.topology.kernel_cores, vec![0]);
    assert_eq!(sw1.cpu.topology.user_cores, vec![1, 2, 3]);
    assert!(sw1.has_fixed_driver("tegra-gm20b"));
    assert!(sw1.has_fixed_driver("tegra-dc"));
    assert!(sw1.has_fixed_driver("tegra-alc5639"));
    assert!(sw1.has_fixed_driver("tegra-switch-pmic"));
    assert!(sw1.has_fixed_driver("tegra-sdmmc"));
    assert!(sw1.has_fixed_driver("brcm-bcm4356"));
    assert!(sw1.has_fixed_driver("touch-hid"));
    assert!(sw1.has_fixed_driver("joycon-rail"));
    assert!(sw1.loom.enabled);
    assert_eq!(sw1.loom.toolchain_rev, "loom-maxwell-sm53");
    assert!(
        sw1.loom
            .targets
            .iter()
            .any(|t| t.name == "gpu0" && t.isa == "gm20b")
    );
    assert_eq!(sw1.boot.car_base, Some(0x6000_6000));
    assert_eq!(sw1.boot.pmc_base, Some(0x7000_E400));
    assert_eq!(sw1.boot.mc_base, Some(0x7001_9000));
    assert_eq!(sw1.boot.emc_base, Some(0x7001_B000));
    assert_eq!(sw1.boot.dc_base, Some(0x5420_0000));
    assert_eq!(sw1.boot.dsi_base, Some(0x5430_0000));
    assert_eq!(sw1.boot.pinmux_base, Some(0x7000_3000));
    assert_eq!(sw1.boot.gpio_base, Some(0x6000_D000));
    assert_eq!(sw1.boot.pmic.cpu_pmic_addr, Some(0x1B));
    assert_eq!(sw1.boot.pins.len(), 29);
    assert_eq!(sw1.boot.gpios.len(), 10);
    for (name, offset, val) in [
        ("TOUCH_INT", 0x220u32, 0x0058u32),
        ("BUTTON_POWER_ON", 0x230, 0x0058),
        ("BUTTON_VOL_UP", 0x234, 0x0058),
        ("BUTTON_VOL_DOWN", 0x238, 0x0058),
    ] {
        assert!(
            sw1.boot
                .pins
                .iter()
                .any(|p| p.name == name && p.offset == offset && p.value == val),
            "missing expected pinmux entry {name} (0x{offset:x} = 0x{val:04x})"
        );
    }
    for (name, bit) in [
        ("TOUCH_INT", 1u8),
        ("BTN_POWER", 5),
        ("BTN_VOL_UP", 6),
        ("BTN_VOL_DOWN", 7),
    ] {
        assert!(
            sw1.boot.gpios.iter().any(|g| g.name == name
                && g.bank_offset == 0x500
                && g.port_offset == 0x0C
                && g.bit == bit
                && !g.output
                && !g.high),
            "missing expected input GPIO entry {name} (PX{bit})"
        );
    }
    assert_eq!(sw1.boot.memory_training.mode, "tegra210_emc");
    assert_eq!(sw1.boot.ram_profiles.len(), 6);
    assert!(
        sw1.boot
            .ram_profiles
            .iter()
            .any(|p| p.soc_rev == "T210" && p.vendor == "Samsung" && p.dram_type == "LPDDR4" && p.size_mib == 4096)
    );
    assert!(
        sw1.boot
            .ram_profiles
            .iter()
            .any(|p| p.soc_rev == "T210B01" && p.vendor == "Micron" && p.dram_type == "LPDDR4X" && p.size_mib == 4096)
    );
    assert_eq!(sw1.boot.display.width, 1280);
    assert_eq!(sw1.boot.display.height, 720);
    assert_eq!(sw1.boot.display.bpp, 32);
    assert_eq!(sw1.boot.pmic.model, "max77620");
    assert_eq!(sw1.boot.pmic.addr, Some(0x3C));
    assert_eq!(sw1.boot.storage.sdmmc_base, Some(0x700B_0000));
    assert_eq!(sw1.boot.storage.bus_width, 4);

    // Non-Switch profiles must keep backwards-compatible empty/auto boot config defaults.
    for other in [
        "qemu-x86_64.toml",
        "qemu-aarch64.toml",
        "apple-m5-max.toml",
        "amd-strix-halo-395.toml",
        "samsung-s25-ultra-sm-s938w.toml",
        "moto-edge70-fusion.toml",
    ] {
        let om = MachineManifest::load(&profiles_dir.join(other)).unwrap();
        assert_eq!(om.boot.memory_training.mode, "auto");
        assert!(
            om.boot.ram_profiles.is_empty(),
            "{other} must have empty ram_profiles"
        );
    }
}

#[test]
fn round_trips_auto_probed_fixed_driver_metadata_in_toml() {
    let profiles_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../profiles");
    let mut manifest =
        MachineManifest::load(&profiles_dir.join("amd-strix-halo-395.toml")).unwrap();
    manifest.drivers.fixed.push(FixedDriver {
        name: "audio_acp0".into(),
        driver: "amd-acp-v6".into(),
        bus: "pci".into(),
        base: Some(0x0000_00fc_8000_0000),
        irq: Some(47),
        bdf: Some("0000:c3:00.5".into()),
        pci_vendor: Some(0x1022),
        pci_device: Some(0x15e2),
        firmware: Some("/firmware/amdgpu/acp_6_3.bin".into()),
        ..Default::default()
    });

    let toml_text = manifest.to_toml_pretty().expect("serialize TOML");
    assert!(toml_text.contains("bdf = \"0000:c3:00.5\""));
    assert!(toml_text.contains("irq = 47"));
    assert!(toml_text.contains("firmware = \"/firmware/amdgpu/acp_6_3.bin\""));

    let decoded: MachineManifest = toml::from_str(&toml_text).expect("deserialize round-trip TOML");
    decoded
        .validate()
        .expect("round-tripped manifest validates");
    assert_eq!(decoded, manifest);

    let acp = decoded
        .drivers
        .fixed
        .iter()
        .find(|d| d.name == "audio_acp0")
        .expect("amd-acp-v6 driver must survive round-trip");
    assert_eq!(acp.driver, "amd-acp-v6");
    assert_eq!(acp.base, Some(0x0000_00fc_8000_0000));
    assert_eq!(acp.irq, Some(47));
    assert_eq!(acp.bdf.as_deref(), Some("0000:c3:00.5"));
    assert_eq!(acp.pci_vendor, Some(0x1022));
    assert_eq!(acp.pci_device, Some(0x15e2));
    assert_eq!(acp.firmware.as_deref(), Some("/firmware/amdgpu/acp_6_3.bin"));
}
