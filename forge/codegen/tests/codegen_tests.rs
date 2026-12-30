use forge_codegen::{
    DefaultUserConfig, EmitterPipeline, classify_driver, generate_with_user,
    parse_default_user_from_toml,
};
use forge_manifest::{FixedDriver, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinoforge_codegen_test_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn generates_clean_machine_cfg_for_qemu_x86_64_aarch64_riscv64_and_apple_m5() {
    let root = repo_root();
    let tmp = unique_tmp_dir("all_profiles");
    let default_user = DefaultUserConfig::new(1000, "admin");

    let checks = [
        ("qemu-x86_64.toml", "X86_64Arch", "sysv64", "VirtioBlkDevice"),
        ("qemu-aarch64.toml", "Aarch64Arch<4096>", "C", "Pl011Uart"),
        ("apple-m5-max.toml", "Aarch64Arch<16384>", "C", "AppleM5GpuDevice"),
        (
            "amd-strix-halo-395.toml",
            "X86_64Arch",
            "sysv64",
            "AmdXdna2Device<TargetDma>",
        ),
        (
            "samsung-s25-ultra-sm-s938w.toml",
            "Aarch64Arch<4096>",
            "C",
            "Adreno830Device",
        ),
        ("moto-edge70-fusion.toml", "Aarch64Arch<4096>", "C", "Adreno810Device"),
        (
            "nintendo-switch-1.toml",
            "Aarch64Arch<4096>",
            "C",
            "TegraGm20bDevice<TargetDma>",
        ),
        (
            "qemu-riscv64.toml",
            "Riscv64Arch",
            "C",
            "Ns16550Uart<kernel_hal::MmioBus8>",
        ),
    ];

    for (profile, expected_arch, expected_abi, expected_dev) in checks {
        let manifest = MachineManifest::load(&root.join("forge/profiles").join(profile))
            .unwrap_or_else(|e| panic!("failed to load {profile}: {e:#}"));
        let out_dir = tmp.join(&manifest.machine.id);
        let generated = generate_with_user(&manifest, &root, &out_dir, &default_user).unwrap();

        let lib_rs = fs::read_to_string(generated.machine_cfg_dir.join("src/lib.rs")).unwrap();
        let main_rs = fs::read_to_string(generated.kernel_image_dir.join("src/main.rs")).unwrap();
        let users_toml = fs::read_to_string(generated.config_dir.join("users.toml")).unwrap();
        let devices_hpp =
            fs::read_to_string(generated.generated_include_dir.join("dinoforge/devices.hpp"))
                .unwrap();

        assert!(
            lib_rs.contains(expected_arch),
            "{profile}: missing {expected_arch}"
        );
        assert!(
            lib_rs.contains(expected_dev),
            "{profile}: missing {expected_dev}"
        );
        assert!(
            main_rs.contains(&format!("pub extern \"{expected_abi}\" fn _start")),
            "{profile}: missing ABI {expected_abi}"
        );
        assert!(users_toml.contains("uid = 1000"));
        assert!(users_toml.contains("name = \"admin\""));
        assert!(users_toml.contains("home = \"/users/admin\""));
        assert!(devices_hpp.contains("namespace devices {"));
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn generates_bare_metal_nvme_amdgpu_eth_wifi_and_virtio_gpu_metadata_and_slots() {
    let root = repo_root();
    let tmp = unique_tmp_dir("bare_metal");
    let mut manifest =
        MachineManifest::load(&root.join("forge/profiles/amd-strix-halo-395.toml")).unwrap();
    manifest.drivers.fixed.push(FixedDriver {
        name: "eth0".into(),
        driver: "eth-universal".into(),
        bus: "pci".into(),
        vendor_id: Some(0x8086),
        device_id: Some(0x1592),
        iface: Some("eth0".into()),
        ..Default::default()
    });
    manifest.drivers.fixed.push(FixedDriver {
        name: "e1000e0".into(),
        driver: "e1000e".into(),
        bus: "pci".into(),
        vendor_id: Some(0x8086),
        device_id: Some(0x10D3),
        iface: Some("eth1".into()),
        ..Default::default()
    });
    manifest.drivers.fixed.push(FixedDriver {
        name: "wlan0".into(),
        driver: "wifi-universal".into(),
        bus: "pci".into(),
        vendor_id: Some(0x14C3),
        device_id: Some(0x7925),
        iface: Some("wlan0".into()),
        ..Default::default()
    });
    manifest.drivers.fixed.push(FixedDriver {
        name: "vgpu0".into(),
        driver: "virtio-gpu".into(),
        bus: "pci".into(),
        vendor_id: Some(0x1AF4),
        device_id: Some(0x1050),
        ..Default::default()
    });

    let user = DefaultUserConfig::new(1001, "builder");
    let generated = generate_with_user(&manifest, &root, &tmp, &user).unwrap();
    let cargo = fs::read_to_string(generated.machine_cfg_dir.join("Cargo.toml")).unwrap();
    let lib_rs = fs::read_to_string(generated.machine_cfg_dir.join("src/lib.rs")).unwrap();
    let users_toml = fs::read_to_string(generated.config_dir.join("users.toml")).unwrap();

    assert!(cargo.contains("drv-nvme"));
    assert!(cargo.contains("drv-amdgpu"));
    assert!(cargo.contains("drv-intel-e1000e"));
    assert!(cargo.contains("drv-eth-universal"));
    assert!(cargo.contains("drv-wifi-universal"));
    assert!(cargo.contains("drv-virtio-gpu"));

    assert!(lib_rs.contains("pub const HAS_NVME: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_AMDGPU: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_E1000E: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_ETH_UNIVERSAL: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_WIFI_UNIVERSAL: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_VIRTIO_GPU: bool = true;"));
    assert!(lib_rs.contains("type BootBlock = drv_nvme::NvmeDevice<TargetDma>;"));
    assert!(lib_rs.contains("pub amdgpu0: Option<drv_amdgpu::AmdGpuDevice<TargetDma>>,"));
    assert!(lib_rs.contains("pub eth0: Option<drv_eth_universal::EthPciDevice>,"));
    assert!(lib_rs.contains("pub wifi0: Option<drv_wifi_universal::WifiPciDevice>,"));
    assert!(lib_rs.contains("pub virtio_gpu0: Option<drv_virtio_gpu::VirtioGpuHw>,"));

    assert!(users_toml.contains("uid = 1001"));
    assert!(users_toml.contains("name = \"builder\""));
    assert!(users_toml.contains("home = \"/users/builder\""));

    assert_eq!(classify_driver("eth-universal"), 2);
    assert_eq!(classify_driver("wifi-universal"), 2);
    assert_eq!(classify_driver("e1000e"), 2);
    assert_eq!(classify_driver("nvme"), 1);
    assert_eq!(classify_driver("amdgpu-gfx1151"), 3);
    assert_eq!(classify_driver("virtio-gpu"), 3);
    assert_eq!(classify_driver("intel-hda"), 9);
    assert_eq!(classify_driver("amd-acp-v6"), 9);
    assert_eq!(classify_driver("apple-mca"), 9);
    assert_eq!(classify_driver("qcom-sm8750-lpass"), 9);
    assert_eq!(classify_driver("amd-smu-ec"), 10);
    assert_eq!(classify_driver("apple-smc"), 10);
    assert_eq!(classify_driver("qcom-sm8750-pmic"), 10);
    assert_eq!(classify_driver("usb-uvc"), 11);
    assert_eq!(classify_driver("apple-isp"), 11);
    assert_eq!(classify_driver("samsung-s25-ultra-camss"), 11);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn generates_universal_drivers_for_apple_m5_max_strix_halo_and_s25_ultra() {
    let root = repo_root();
    let tmp = unique_tmp_dir("universal_flagships");
    let default_user = DefaultUserConfig::new(1000, "admin");

    // 1. Apple M5 Max
    let m5 = MachineManifest::load(&root.join("forge/profiles/apple-m5-max.toml")).unwrap();
    let m5_gen = generate_with_user(&m5, &root, &tmp.join("m5"), &default_user).unwrap();
    let m5_cargo = fs::read_to_string(m5_gen.machine_cfg_dir.join("Cargo.toml")).unwrap();
    let m5_lib = fs::read_to_string(m5_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    for dep in [
        "drv-apple-m5-gpu",
        "drv-npu-universal",
        "drv-sec-apple-sep",
        "drv-nvme",
        "drv-wifi-universal",
        "drv-display-universal",
        "drv-audio-universal",
        "drv-power-universal",
        "drv-touch-hid",
        "drv-camera-universal",
        "drv-goodix-fp",
        "drv-usb4",
    ] {
        assert!(m5_cargo.contains(dep), "apple-m5-max missing dep {dep}");
    }
    assert!(m5_lib.contains("AppleAns2Device<TargetDma>"));
    assert!(m5_lib.contains("drv_npu_universal::devices::apple_ane::AppleAneDevice<TargetDma>"));
    assert!(m5_lib.contains("drv_display_universal::devices::apple_dcp::AppleDcpDevice"));
    assert!(m5_lib.contains("drv_audio_universal::devices::apple_mca::AppleMcaDevice"));
    assert!(m5_lib.contains(
        "drv_audio_universal::devices::apple_mca::open_apple_mca(None, AUDIO_PROBED_IRQ.unwrap_or(0))"
    ));
    assert!(m5_lib.contains("drv_power_universal::devices::apple_smc::AppleSmcDevice"));
    assert!(m5_lib.contains("drv_power_universal::devices::apple_smc::open_apple_smc(None)"));
    assert!(m5_lib.contains("drv_camera_universal::devices::apple_isp::AppleIspCameraDevice"));
    assert!(m5_lib.contains("APPLE_TOUCH_ID_M5"));
    assert!(m5_lib.contains("AppleSpiHidHw"));
    assert!(m5_lib.contains("apple_n1_descriptor"));
    assert!(m5_lib.contains("new_apple_m5_tb5_manager"));
    assert!(!m5_lib.contains("UniversalAudioDevice"));
    assert!(!m5_lib.contains("UniversalPowerDevice"));
    assert!(!m5_lib.contains("UniversalDisplayDevice"));
    assert!(!m5_lib.contains("UniversalNpuEngine"));
    assert!(!m5_lib.contains("UniversalCameraEngine"));
    assert!(
        !m5_lib.contains("target_arch"),
        "must have zero #[cfg(target_arch)]"
    );

    // 2. AMD Strix Halo 395
    let amd =
        MachineManifest::load(&root.join("forge/profiles/amd-strix-halo-395.toml")).unwrap();
    let amd_gen = generate_with_user(&amd, &root, &tmp.join("amd"), &default_user).unwrap();
    let amd_cargo = fs::read_to_string(amd_gen.machine_cfg_dir.join("Cargo.toml")).unwrap();
    let amd_lib = fs::read_to_string(amd_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    for dep in [
        "drv-nvme",
        "drv-amdgpu",
        "drv-npu-universal",
        "drv-sec-amd-psp",
        "drv-display-universal",
        "drv-audio-universal",
        "drv-power-universal",
        "drv-camera-universal",
        "drv-wifi-universal",
        "drv-eth-universal",
        "drv-usb4",
    ] {
        assert!(
            amd_cargo.contains(dep),
            "amd-strix-halo-395 missing dep {dep}"
        );
    }
    assert!(amd_lib.contains("drv_npu_universal::devices::amd_xdna2::AmdXdna2Device<TargetDma>"));
    assert!(amd_lib.contains("drv_display_universal::devices::amd_dcn35::AmdDcn35Device"));
    assert!(amd_lib.contains("drv_audio_universal::devices::amd_acp_v6::AmdAcpV6Device"));
    assert!(amd_lib.contains(
        "drv_audio_universal::devices::amd_acp_v6::open_amd_acp_v6(None, AUDIO_PROBED_IRQ.unwrap_or(0))"
    ));
    assert!(amd_lib.contains("drv_power_universal::devices::amd_smu_ec::AmdSmuEcDevice"));
    assert!(amd_lib.contains("drv_power_universal::devices::amd_smu_ec::open_amd_smu_ec(None)"));
    assert!(amd_lib.contains("drv_camera_universal::devices::usb_uvc::UsbUvcCameraDevice"));
    assert!(amd_lib.contains("new_amd_psp_engine"));
    assert!(amd_lib.contains("new_amd_strix_halo_manager"));
    assert!(!amd_lib.contains("UniversalAudioDevice"));
    assert!(!amd_lib.contains("UniversalPowerDevice"));
    assert!(!amd_lib.contains("UniversalDisplayDevice"));
    assert!(!amd_lib.contains("UniversalNpuEngine"));
    assert!(!amd_lib.contains("UniversalCameraEngine"));
    assert!(
        !amd_lib.contains("target_arch"),
        "must have zero #[cfg(target_arch)]"
    );

    // 3. Samsung Galaxy S25 Ultra (SM-S938W)
    let s25u =
        MachineManifest::load(&root.join("forge/profiles/samsung-s25-ultra-sm-s938w.toml"))
            .unwrap();
    let s25_gen = generate_with_user(&s25u, &root, &tmp.join("s25u"), &default_user).unwrap();
    let s25_cargo = fs::read_to_string(s25_gen.machine_cfg_dir.join("Cargo.toml")).unwrap();
    let s25_lib = fs::read_to_string(s25_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    let s25_devices_toml = fs::read_to_string(s25_gen.config_dir.join("devices.toml")).unwrap();
    for dep in [
        "drv-pl011-uart",
        "drv-uefi-gop",
        "drv-adreno810",
        "drv-npu-universal",
        "drv-display-universal",
        "drv-camera-universal",
        "drv-audio-universal",
        "drv-power-universal",
        "drv-nvme",
        "drv-touch-hid",
        "drv-goodix-fp",
        "drv-wifi-universal",
    ] {
        assert!(
            s25_cargo.contains(dep),
            "samsung-s25-ultra missing dep {dep}"
        );
    }
    assert!(s25_lib.contains("Adreno830Device<TargetDma>"));
    assert!(s25_lib.contains("new_adreno830"));
    assert!(
        s25_lib.contains("drv_npu_universal::devices::qcom_hexagon::QcomHexagonDevice<TargetDma>")
    );
    assert!(s25_lib.contains("HexagonArch::V79Sm8750"));
    assert!(s25_lib.contains("drv_display_universal::devices::qcom_mdss::QcomMdssDevice"));
    assert!(s25_lib.contains("QcomPanelProfile::SamsungS25UltraLtpo"));
    assert!(
        s25_lib.contains("drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraDevice")
    );
    assert!(s25_lib.contains("SpectraPlatformLayout::SamsungS25Ultra"));
    assert!(s25_lib.contains("drv_audio_universal::devices::qcom_lpass::QcomLpassAudioDevice"));
    assert!(s25_lib.contains("QcomLpassVariant::Sm8750"));
    assert!(s25_lib.contains("drv_power_universal::devices::qcom_pmic::QcomPmicPowerDevice"));
    assert!(s25_lib.contains("QcomPmicVariant::Sm8750S25Ultra"));
    assert!(s25_lib.contains("pub const AUDIO_PROBED_BASE: Option<u64> = Some(0x3000000);"));
    assert!(s25_lib.contains("pub const POWER_PROBED_BASE: Option<u64> = Some(0x17a00000);"));
    assert!(s25_lib.contains("pub const DISPLAY_PROBED_BASE: Option<u64> = Some(0xae00000);"));
    assert!(s25_lib.contains("pub const NPU_PROBED_BASE: Option<u64> = Some(0x30000000);"));
    assert!(s25_lib.contains("pub const CAMERA_PROBED_BASE: Option<u64> = Some(0xac13000);"));
    assert!(s25_lib.contains("Ufs4Device<TargetDma>"));
    assert!(s25_lib.contains("UFS_PROFILE_SM8750_S25_ULTRA"));
    assert!(s25_lib.contains("WacomSpenHw"));
    assert!(s25_lib.contains("QCOM_3D_SONIC_GEN2_SM8750"));
    assert!(s25_lib.contains("qcom_wcn7851_descriptor"));
    assert!(s25_devices_toml.contains("base = 0x3000000"));
    assert!(
        !s25_lib.contains("target_arch"),
        "must have zero #[cfg(target_arch)]"
    );

    // 4. Motorola Edge 70 Fusion (SM7635) + Intel HDA / Probed PCI Metadata Verification
    let moto =
        MachineManifest::load(&root.join("forge/profiles/moto-edge70-fusion.toml")).unwrap();
    let moto_gen = generate_with_user(&moto, &root, &tmp.join("moto"), &default_user).unwrap();
    let moto_lib = fs::read_to_string(moto_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    assert!(moto_lib.contains("drv_audio_universal::devices::qcom_lpass::QcomLpassAudioDevice"));
    assert!(moto_lib.contains("QcomLpassVariant::Sm7635"));
    assert!(moto_lib.contains("drv_power_universal::devices::qcom_pmic::QcomPmicPowerDevice"));
    assert!(moto_lib.contains("QcomPmicVariant::Sm7635Edge70Fusion"));
    assert!(
        moto_lib.contains("drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraDevice")
    );
    assert!(moto_lib.contains("SpectraPlatformLayout::MotoEdge70Fusion"));

    let mut hda_manifest =
        MachineManifest::load(&root.join("forge/profiles/qemu-x86_64.toml")).unwrap();
    hda_manifest.drivers.fixed.push(FixedDriver {
        name: "audio0".into(),
        driver: "intel-hda".into(),
        bus: "pci".into(),
        base: Some(0xfe02_0000),
        irq: Some(48),
        bdf: Some("0000:00:1b.0".into()),
        pci_vendor: Some(0x8086),
        pci_device: Some(0x2668),
        ..Default::default()
    });
    let hda_gen =
        generate_with_user(&hda_manifest, &root, &tmp.join("hda"), &default_user).unwrap();
    let hda_lib = fs::read_to_string(hda_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    let hda_devices_toml = fs::read_to_string(hda_gen.config_dir.join("devices.toml")).unwrap();
    assert!(hda_lib.contains("drv_audio_universal::devices::intel_hda::IntelHdaDevice"));
    assert!(hda_lib.contains(
        "drv_audio_universal::devices::intel_hda::open_intel_hda(None, AUDIO_PROBED_IRQ.unwrap_or(0))"
    ));
    assert!(hda_lib.contains("pub const AUDIO_PROBED_BASE: Option<u64> = Some(0xfe020000);"));
    assert!(hda_lib.contains("pub const AUDIO_PROBED_IRQ: Option<u32> = Some(48);"));
    assert!(hda_lib.contains("pub fn bind_audio_mmio(&mut self, virt_mmio_base: u64)"));
    assert!(hda_devices_toml.contains("base = 0xfe020000"));
    assert!(hda_devices_toml.contains("irq = 48"));
    assert!(hda_devices_toml.contains("bdf = \"0000:00:1b.0\""));
    assert!(hda_devices_toml.contains("pci_vendor = 0x8086"));
    assert!(hda_devices_toml.contains("pci_device = 0x2668"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn generates_direct_concrete_leaves_for_nintendo_switch_1() {
    let root = repo_root();
    let tmp = unique_tmp_dir("switch1");
    let default_user = DefaultUserConfig::new(1000, "admin");

    let sw1 = MachineManifest::load(&root.join("forge/profiles/nintendo-switch-1.toml")).unwrap();
    let sw1_gen = generate_with_user(&sw1, &root, &tmp.join("sw1"), &default_user).unwrap();
    let cargo = fs::read_to_string(sw1_gen.machine_cfg_dir.join("Cargo.toml")).unwrap();
    let lib_rs = fs::read_to_string(sw1_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    let devices_toml = fs::read_to_string(sw1_gen.config_dir.join("devices.toml")).unwrap();
    let devices_hpp =
        fs::read_to_string(sw1_gen.generated_include_dir.join("dinoforge/devices.hpp")).unwrap();

    for dep in [
        "drv-serial-uart",
        "drv-uefi-gop",
        "drv-tegra-gm20b",
        "drv-display-universal",
        "drv-audio-universal",
        "drv-power-universal",
        "drv-nvme",
        "drv-wifi-universal",
        "drv-touch-hid",
    ] {
        assert!(cargo.contains(dep), "nintendo-switch-1 missing dep {dep}");
    }

    assert!(lib_rs.contains("drv_serial_uart::new_mmio32_preinit(boot_info.hhdm_offset + 0x70006000)"));
    assert!(lib_rs.contains("kernel_arch_aarch64::gic::configure_gicv2(0x5004_1000, 0x5004_2000);"));
    assert!(lib_rs.contains("kernel_arch_aarch64::smp::set_psci_use_smc(true);"));
    assert!(lib_rs.contains("pub const HAS_TEGRA_GM20B: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_TEGRA_SDMMC: bool = true;"));
    assert!(lib_rs.contains("pub const HAS_JOYCON_RAIL: bool = true;"));
    assert!(lib_rs.contains("pub gpu0: drv_tegra_gm20b::TegraGm20bDevice<TargetDma>,"));
    assert!(lib_rs.contains("drv_tegra_gm20b::open_tegra_gm20b(None, 4 * 1024 * 1024 * 1024)"));
    assert!(
        lib_rs.contains("pub display0: drv_display_universal::devices::tegra_dc::TegraDcDevice,")
    );
    assert!(lib_rs.contains("drv_display_universal::devices::tegra_dc::open_tegra_dc(None)"));
    assert!(lib_rs
        .contains("pub audio0: drv_audio_universal::devices::tegra_alc5639::TegraAlc5639Device,"));
    assert!(lib_rs.contains(
        "drv_audio_universal::devices::tegra_alc5639::open_tegra_alc5639(None, AUDIO_PROBED_IRQ.unwrap_or(0))"
    ));
    assert!(lib_rs.contains("pub const AUDIO_PROBED_IRQ: Option<u32> = Some(109);"));
    assert!(lib_rs.contains(
        "pub power0: drv_power_universal::devices::tegra_switch_pmic::TegraSwitchPmicDevice,"
    ));
    assert!(
        lib_rs.contains("drv_power_universal::devices::tegra_switch_pmic::open_tegra_switch_pmic(None)")
    );
    assert!(lib_rs.contains("type BootBlock = drv_nvme::TegraSdmmcDevice<TargetDma>;"));
    assert!(lib_rs.contains("pub storage0: drv_nvme::TegraSdmmcDevice<TargetDma>,"));
    assert!(lib_rs.contains(
        "drv_nvme::open_tegra_sdmmc(drv_nvme::TegraSdmmcSlot::MicroSd1, Some(boot_info.hhdm_offset + 0x700b0000), 62_914_560)"
    ));
    assert!(lib_rs.contains("drv_wifi_universal::brcm_bcm4356_switch_descriptor()"));
    assert!(lib_rs.contains("pub touch0: drv_touch_hid::TouchEngine<drv_touch_hid::StmFts4TouchHw>,"));
    assert!(lib_rs.contains("pub buttons0: drv_touch_hid::SwitchConsoleButtonsHw,"));
    assert!(lib_rs.contains("pub joycon0: drv_touch_hid::SwitchJoyConRailHw,"));
    assert!(lib_rs.contains(
        "drv_touch_hid::SwitchJoyConRailHw::new(Some(boot_info.hhdm_offset + 0x70006040), Some(boot_info.hhdm_offset + 0x70006200),"
    ));
    assert!(
        !lib_rs.contains("pub joycon_hw0:"),
        "must not emit duplicate joycon_hw0 field"
    );
    assert!(
        !lib_rs.contains("JoyConRailDevice"),
        "must not emit dead duplicate JoyConRailDevice field"
    );
    assert!(lib_rs.contains("fn poll_input_event(&mut self, now_ns: u64)"));
    assert!(lib_rs.contains("fn gpu_telemetry_info(&self)"));
    assert!(lib_rs.contains("Maxwell GM20B"));
    assert!(!lib_rs.contains("UniversalAudioDevice"));
    assert!(!lib_rs.contains("UniversalPowerDevice"));
    assert!(!lib_rs.contains("UniversalDisplayDevice"));
    assert!(
        !lib_rs.contains("target_arch"),
        "must have zero #[cfg(target_arch)]"
    );

    assert!(devices_toml.contains("form_factor = \"tablet\""));
    assert!(devices_toml.contains("base = 0x57000000"));
    assert!(devices_toml.contains("irq = 109"));
    assert!(devices_hpp.contains("inline constexpr const char* form_factor = \"tablet\";"));

    assert_eq!(classify_driver("tegra-gm20b"), 3);
    assert_eq!(classify_driver("tegra-dc"), 5);
    assert_eq!(classify_driver("tegra-alc5639"), 9);
    assert_eq!(classify_driver("tegra-switch-pmic"), 10);
    assert_eq!(classify_driver("tegra-sdmmc"), 1);
    assert_eq!(classify_driver("brcm-bcm4356"), 2);
    assert_eq!(classify_driver("joycon-rail"), 8);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn parses_custom_user_from_users_toml() {
    let raw = "[[user]]\nuid = 2000\nname = \"dino_ops\"\nhome = \"/users/dino_ops\"\n";
    let cfg = parse_default_user_from_toml(raw).expect("must parse [[user]]");
    assert_eq!(cfg.uid, 2000);
    assert_eq!(cfg.name, "dino_ops");
    assert_eq!(cfg.home, "/users/dino_ops");
}

#[test]
fn crtp_emitter_pipeline_accumulates_deduplicated_plan() {
    let root = repo_root();
    let manifest = MachineManifest::load(&root.join("forge/profiles/apple-m5-max.toml")).unwrap();
    let plan = EmitterPipeline::build_plan(&manifest, &root);

    assert_eq!(plan.inventory_consts.len(), 21);
    assert_eq!(plan.probed_consts.len(), 6);
    assert_eq!(plan.boot_block_type, "drv_nvme::AppleAns2Device<TargetDma>");
    assert!(!plan.extra_methods.is_empty());

    // Ensure Cargo deps are strictly deduplicated.
    let mut names: Vec<&str> = plan.cargo_deps.iter().map(|(n, _)| n.as_str()).collect();
    let total = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), total, "duplicate Cargo deps emitted in plan");
}

#[test]
fn emits_static_dvfs_and_storage_clock_gate_methods_on_platform_devices() {
    let root = repo_root();
    let tmp = unique_tmp_dir("dvfs_codegen");
    let default_user = DefaultUserConfig::new(1000, "admin");

    // 1. Switch 1 (has both power0 and boot_block storage0)
    let sw1 = MachineManifest::load(&root.join("forge/profiles/nintendo-switch-1.toml")).unwrap();
    let sw1_gen = generate_with_user(&sw1, &root, &tmp.join("sw1"), &default_user).unwrap();
    let sw1_lib = fs::read_to_string(sw1_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    assert!(sw1_lib.contains("fn set_power_mode(&mut self, mode: u8)"));
    assert!(sw1_lib.contains("self.power0.set_power_mode(kernel_driver_kit::power_crtp::SystemPowerMode::from_u8(mode))"));
    assert!(sw1_lib.contains("fn set_domain_freq_khz(&mut self, domain: u8, target_khz: u32)"));
    assert!(sw1_lib.contains("Some(kernel_driver_kit::power_crtp::ClockDomain::Storage)"));
    assert!(sw1_lib.contains("Some(blk) => blk.set_clock_khz(target_khz)"));
    assert!(sw1_lib.contains("self.power0.set_domain_freq_khz(dom, target_khz)"));
    assert!(sw1_lib.contains("fn set_storage_clock_gated(&mut self, gated: bool)"));
    assert!(sw1_lib.contains("blk.set_clock_gated(gated)"));
    assert!(sw1_lib.contains("fn load_dram_opp_table(&mut self, table: &runtime_abi::DramOppTable)"));
    assert!(sw1_lib.contains("self.power0.load_dram_opp_table(table)"));
    assert!(!sw1_lib.contains("dyn "), "generated PlatformDevices must have zero dyn dispatch");

    // 2. QEMU x86_64 (has boot_block blk0, no power0)
    let qx = MachineManifest::load(&root.join("forge/profiles/qemu-x86_64.toml")).unwrap();
    let qx_gen = generate_with_user(&qx, &root, &tmp.join("qx"), &default_user).unwrap();
    let qx_lib = fs::read_to_string(qx_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    assert!(!qx_lib.contains("self.power0"));
    assert!(qx_lib.contains("fn set_domain_freq_khz(&mut self, domain: u8, target_khz: u32)"));
    assert!(qx_lib.contains("Some(blk) => blk.set_clock_khz(target_khz)"));
    assert!(qx_lib.contains("fn set_storage_clock_gated(&mut self, gated: bool)"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn platform_early_fb_log_setting_gates_gop_console_and_rotation() {
    let root = repo_root();
    let tmp = unique_tmp_dir("early_fb_log");
    let default_user = DefaultUserConfig::new(1000, "admin");

    // 1. Switch 1: early_fb_log = true + rotation_deg = 90 -> upright landscape early FB console
    let sw1 = MachineManifest::load(&root.join("forge/profiles/nintendo-switch-1.toml")).unwrap();
    assert!(sw1.boot.early_fb_log_enabled());
    assert_eq!(sw1.boot.display.rotation_deg, 90);
    let sw1_gen = generate_with_user(&sw1, &root, &tmp.join("sw1"), &default_user).unwrap();
    let sw1_lib = fs::read_to_string(sw1_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    assert!(sw1_lib.contains("pub const HAS_EARLY_FB_LOG: bool = true;"));
    assert!(sw1_lib.contains("FbRotation::from_degrees(90)"));
    assert!(sw1_lib.contains("fn set_fb_console_enabled(&mut self, enabled: bool)"));
    assert!(sw1_lib.contains("fn display_rotation_deg(&self) -> u16"));
    assert!(sw1_lib.contains("gop.write_str(s);"));

    // 2. Explicit platform opt-out: early_fb_log = false strips gop0 and drv-uefi-gop cleanly
    let mut sw1_off = sw1.clone();
    sw1_off.boot.early_fb_log = Some(false);
    assert!(!sw1_off.boot.early_fb_log_enabled());
    let off_gen = generate_with_user(&sw1_off, &root, &tmp.join("sw1_off"), &default_user).unwrap();
    let off_lib = fs::read_to_string(off_gen.machine_cfg_dir.join("src/lib.rs")).unwrap();
    let off_cargo = fs::read_to_string(off_gen.machine_cfg_dir.join("Cargo.toml")).unwrap();
    assert!(off_lib.contains("pub const HAS_EARLY_FB_LOG: bool = false;"));
    assert!(!off_lib.contains("pub gop0:"));
    assert!(!off_lib.contains("fn set_fb_console_enabled"));
    assert!(!off_cargo.contains("drv-uefi-gop"));

    let _ = fs::remove_dir_all(&tmp);
}
