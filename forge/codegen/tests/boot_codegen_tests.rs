use forge_codegen::{DefaultUserConfig, emit_boot_config_rs, generate_with_user};
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    let dir = std::env::temp_dir().join(format!("dinoforge_boot_codegen_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn generates_switch1_boot_cfg_and_ram_profiles_and_compiles_with_boot_stage_core() {
    let root = repo_root();
    let tmp = unique_tmp_dir("switch1");
    let user = DefaultUserConfig::new(1000, "admin");

    let sw1 = MachineManifest::load(&root.join("forge/profiles/nintendo-switch-1.toml")).unwrap();
    let generated = generate_with_user(&sw1, &root, &tmp.join("sw1"), &user).unwrap();

    let boot_lib = fs::read_to_string(generated.boot_cfg_dir.join("src/lib.rs")).unwrap();
    assert!(boot_lib.contains("#![no_std]"));
    assert!(boot_lib.contains("pub const RAM_PROFILES: &[RamProfile]"));
    assert!(boot_lib.contains("pub const BOOT_CFG: BootStageConfig = BootStageConfig"));
    assert!(boot_lib.contains("profile_id: \"nintendo-switch-1\""));
    assert!(boot_lib.contains("SocRevision::T210"));
    assert!(boot_lib.contains("SocRevision::T210B01"));
    assert!(boot_lib.contains("DramVendor::Samsung"));
    assert!(boot_lib.contains("DramVendor::Hynix"));
    assert!(boot_lib.contains("DramVendor::Micron"));
    assert!(boot_lib.contains("DramType::Lpddr4"));
    assert!(boot_lib.contains("DramType::Lpddr4x"));
    assert!(boot_lib.contains("car_base: 0x60006000"));
    assert!(boot_lib.contains("pmc_base: 0x7000E400"));
    assert!(boot_lib.contains("emc_base: 0x7001B000"));
    assert!(boot_lib.contains("mc_base: 0x70019000"));
    assert!(boot_lib.contains("sdmmc_base: 0x700B0000"));
    assert!(boot_lib.contains("dc_base: 0x54200000"));
    assert!(boot_lib.contains("dsi_base: 0x54300000"));
    assert!(boot_lib.contains("pinmux_base: 0x70003000"));
    assert!(boot_lib.contains("gpio_base: 0x6000D000"));
    assert!(boot_lib.contains("pmic_i2c_base: 0x7000D000"));
    assert!(boot_lib.contains("pmic_addr: 0x3C"));
    assert!(boot_lib.contains("cpu_pmic_addr: 0x1B"));
    assert!(boot_lib.contains("const BOOT_PINS: &[PinmuxEntry]"));
    assert!(boot_lib.contains("const BOOT_GPIOS: &[GpioPinEntry]"));
    assert!(boot_lib.contains("offset: 0x00DC, value: 0x00000040"));
    assert!(boot_lib.contains("bank_offset: 0x0100, port_offset: 0x00, bit: 4"));
    assert!(boot_lib.contains("width: 1280"));
    assert!(boot_lib.contains("height: 720"));
    assert!(boot_lib.contains("bpp: 32"));
    assert!(boot_lib.contains("BootStorageKind::Sdmmc"));

    // Verify generated `boot_cfg` crate compiles cleanly against `boot-stage-core` with `-D warnings`!
    let manifest_arg = generated.boot_cfg_dir.join("Cargo.toml");
    let target_arg = tmp.join("check-target");
    let run_check = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("check");
        if offline {
            cmd.arg("--offline");
        }
        cmd.args([
            "--manifest-path",
            manifest_arg.to_str().unwrap(),
            "--target-dir",
            target_arg.to_str().unwrap(),
        ])
        .env("RUSTFLAGS", "-D warnings")
        .output()
        .unwrap()
    };
    let mut cargo_check = run_check(true);
    if !cargo_check.status.success() {
        let stderr = String::from_utf8_lossy(&cargo_check.stderr);
        if stderr.contains("offline mode") || stderr.contains("no matching package named") {
            cargo_check = run_check(false);
        }
    }
    assert!(
        cargo_check.status.success(),
        "generated boot_cfg failed cargo check:\n{}",
        String::from_utf8_lossy(&cargo_check.stderr)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn non_switch_profiles_emit_empty_ram_profiles_with_zero_dead_board_tables() {
    let root = repo_root();
    for profile in [
        "qemu-x86_64.toml",
        "qemu-aarch64.toml",
        "qemu-riscv64.toml",
        "amd-strix-halo-395.toml",
        "apple-m5-max.toml",
        "samsung-s25-ultra-sm-s938w.toml",
        "moto-edge70-fusion.toml",
    ] {
        let m = MachineManifest::load(&root.join("forge/profiles").join(profile)).unwrap();
        let src = emit_boot_config_rs(&m).unwrap();
        assert!(src.contains("pub const RAM_PROFILES: &[RamProfile] = &[\n];"));
        assert!(src.contains("const BOOT_PINS: &[PinmuxEntry] = &[\n];"));
        assert!(src.contains("const BOOT_GPIOS: &[GpioPinEntry] = &[\n];"));
        assert!(!src.contains("0x60006000"), "{profile} leaked Tegra CAR base");
        assert!(!src.contains("0x70003000"), "{profile} leaked Tegra PINMUX base");
        assert!(!src.contains("DramVendor::Samsung"), "{profile} leaked Switch RAM vendor");
        assert!(src.contains("BootStorageKind::UefiEsp"));
    }
}
