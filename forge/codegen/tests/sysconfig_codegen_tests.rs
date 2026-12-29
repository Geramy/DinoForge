use forge_codegen::{
    DefaultUserConfig, build_sysconfig_blob, build_sysconfig_blob_for_ram, emit_sysconfig_toml,
    emit_sysconfig_toml_for_ram, generate_with_user, resolve_profile_ram_bytes,
};
use forge_manifest::MachineManifest;
use runtime_abi::sysconfig::{SYSCONFIG_SCHEMA_FIELDS, SysConfigError};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const GIB: u64 = 1024 * 1024 * 1024;

fn dinoforge_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn outer_repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinoforge_sysconfig_test_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn emits_valid_profile_scaled_sysconfig_toml_across_all_profiles() {
    let root = dinoforge_root();
    let profiles = [
        ("qemu-x86_64.toml", 2 * GIB),
        ("qemu-aarch64.toml", 2 * GIB),
        ("qemu-riscv64.toml", 2 * GIB),
        ("nintendo-switch-1.toml", 4 * GIB),
        ("android-arm64-phone.toml", 4 * GIB),
        ("moto-edge70-fusion.toml", 8 * GIB),
        ("samsung-s25-ultra-sm-s938w.toml", 12 * GIB),
        ("apple-m5-max.toml", 64 * GIB),
        ("amd-strix-halo-395.toml", 64 * GIB),
    ];

    for (file, expected_ram) in profiles {
        let manifest = MachineManifest::load(&root.join("forge/profiles").join(file)).unwrap();
        assert_eq!(resolve_profile_ram_bytes(&manifest), expected_ram, "{file}");

        let blob = build_sysconfig_blob(&manifest).unwrap();
        assert_eq!(
            blob.validate_bounds_and_ram_with_release(expected_ram, true),
            Ok(())
        );
        assert_eq!(blob.verify_payload_sha256(), Ok(()));

        let toml_text = emit_sysconfig_toml(&manifest).unwrap();
        let parsed: toml::Value = toml::from_str(&toml_text)
            .unwrap_or_else(|e| panic!("{file}: invalid TOML emitted: {e}"));

        // Verify every schema metadata field is present in the emitted TOML
        for field in SYSCONFIG_SCHEMA_FIELDS {
            let section_tbl = parsed
                .get(field.section.as_str())
                .and_then(|v| v.as_table())
                .unwrap_or_else(|| {
                    panic!("{file}: missing section [{}]", field.section.as_str())
                });
            assert!(
                section_tbl.contains_key(field.key),
                "{file}: missing key {}.{}",
                field.section.as_str(),
                field.key
            );
        }

        // Verify non-downgradeable security fields in TOML
        let sec = parsed["security"].as_table().unwrap();
        assert_eq!(sec["enforce_wx"].as_bool(), Some(true));
        assert_eq!(sec["enforce_sandbox_consent"].as_bool(), Some(true));
        assert_eq!(sec["enforce_iommu"].as_bool(), Some(true));
        assert_eq!(sec["allow_unsigned_blob"].as_bool(), Some(false));
        assert_eq!(sec["enforce_kaslr"].as_bool(), Some(true));
        assert_eq!(sec["enforce_smep_smap_pan"].as_bool(), Some(true));
        assert_eq!(sec["enforce_fbe_vault_zeroize"].as_bool(), Some(true));
        assert_eq!(sec["enforce_measured_boot"].as_bool(), Some(true));
        assert_eq!(sec["kptr_restrict"].as_bool(), Some(true));

        let fs_tbl = parsed["fs"].as_table().unwrap();
        assert_eq!(fs_tbl["fbe_required"].as_bool(), Some(true));
        assert_eq!(fs_tbl["aead_verify_reads"].as_bool(), Some(true));
    }
}

#[test]
fn hardware_tiers_scale_monotonically_from_qemu_2g_to_workstations_64g() {
    let root = dinoforge_root();
    let qemu_2g =
        build_sysconfig_blob(&MachineManifest::load(&root.join("forge/profiles/qemu-x86_64.toml")).unwrap())
            .unwrap();
    let qemu_4g = build_sysconfig_blob_for_ram(
        &MachineManifest::load(&root.join("forge/profiles/qemu-x86_64.toml")).unwrap(),
        4 * GIB,
    )
    .unwrap();
    let switch_4g = build_sysconfig_blob(
        &MachineManifest::load(&root.join("forge/profiles/nintendo-switch-1.toml")).unwrap(),
    )
    .unwrap();
    let moto_8g = build_sysconfig_blob(
        &MachineManifest::load(&root.join("forge/profiles/moto-edge70-fusion.toml")).unwrap(),
    )
    .unwrap();
    let s25u_12g = build_sysconfig_blob(
        &MachineManifest::load(&root.join("forge/profiles/samsung-s25-ultra-sm-s938w.toml"))
            .unwrap(),
    )
    .unwrap();
    let m5_64g = build_sysconfig_blob(
        &MachineManifest::load(&root.join("forge/profiles/apple-m5-max.toml")).unwrap(),
    )
    .unwrap();
    let strix_64g = build_sysconfig_blob(
        &MachineManifest::load(&root.join("forge/profiles/amd-strix-halo-395.toml")).unwrap(),
    )
    .unwrap();

    // Monotonic scaling across tiers
    assert!(qemu_2g.net.max_sockets < switch_4g.net.max_sockets);
    assert!(switch_4g.net.max_sockets < moto_8g.net.max_sockets);
    assert!(moto_8g.net.max_sockets < s25u_12g.net.max_sockets);
    assert!(s25u_12g.net.max_sockets < m5_64g.net.max_sockets);

    assert!(qemu_2g.fs.page_cache_mb < switch_4g.fs.page_cache_mb);
    assert!(switch_4g.fs.page_cache_mb < moto_8g.fs.page_cache_mb);
    assert!(moto_8g.fs.page_cache_mb < s25u_12g.fs.page_cache_mb);
    assert!(s25u_12g.fs.page_cache_mb < m5_64g.fs.page_cache_mb);

    assert!(qemu_2g.sched.max_threads < switch_4g.sched.max_threads);
    assert!(switch_4g.sched.max_threads < moto_8g.sched.max_threads);
    assert!(moto_8g.sched.max_threads < s25u_12g.sched.max_threads);
    assert!(s25u_12g.sched.max_threads < m5_64g.sched.max_threads);

    // Constrained devices use higher zram compression ratio than 64 GiB workstations
    assert!(qemu_2g.mm.zram_max_pct > switch_4g.mm.zram_max_pct);
    assert!(switch_4g.mm.zram_max_pct > m5_64g.mm.zram_max_pct);

    // Core-count-aware RX batching on 32-core Strix Halo >= 18-core M5 Max >= 4-core Switch 1
    assert!(strix_64g.net.rx_batch_limit >= m5_64g.net.rx_batch_limit);
    assert!(m5_64g.net.rx_batch_limit > switch_4g.net.rx_batch_limit);

    // Apple M5 Max 16 KiB page-size alignment
    assert_eq!(m5_64g.mm.swap_batch_kb % 16, 0);
    assert!(m5_64g.mm.mmap_min_addr >= 65_536);

    // QEMU 4 GiB override emits valid 4 GiB config
    assert_eq!(
        qemu_4g.validate_bounds_and_ram_with_release(4 * GIB, true),
        Ok(())
    );
    let qemu_4g_toml = emit_sysconfig_toml_for_ram(
        &MachineManifest::load(&root.join("forge/profiles/qemu-x86_64.toml")).unwrap(),
        4 * GIB,
    )
    .unwrap();
    assert!(qemu_4g_toml.contains("target_ram_bytes = 4294967296"));

    // Cross-profile safety: 64 GiB Apple M5 Max blob must be rejected on a 4 GiB Nintendo Switch 1
    assert_eq!(
        m5_64g.validate_bounds_and_ram_with_release(4 * GIB, true),
        Err(SysConfigError::RamOversubscription)
    );
}

#[test]
fn generate_with_user_writes_config_and_etc_dinoforge_sysconfig_toml() {
    let root = dinoforge_root();
    let tmp = unique_tmp_dir("gen_files");
    let manifest =
        MachineManifest::load(&root.join("forge/profiles/nintendo-switch-1.toml")).unwrap();
    let user = DefaultUserConfig::new(1000, "admin");

    let generated = generate_with_user(&manifest, &root, &tmp, &user).unwrap();
    let cfg_sysconfig = fs::read_to_string(generated.config_dir.join("sysconfig.toml")).unwrap();
    let etc_sysconfig =
        fs::read_to_string(tmp.join("generated/etc/dinoforge/sysconfig.toml")).unwrap();

    assert_eq!(cfg_sysconfig, etc_sysconfig);
    assert_eq!(cfg_sysconfig, emit_sysconfig_toml(&manifest).unwrap());
    assert!(cfg_sysconfig.contains("machine_id = \"nintendo-switch-1\""));
    assert!(cfg_sysconfig.contains("page_cache_mb = 256"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn checked_in_config_sysconfig_defaults_match_codegen_output() {
    let droot = dinoforge_root();
    let oroot = outer_repo_root();
    let sysconfig_dir = oroot.join("config/sysconfig");
    if !sysconfig_dir.is_dir() {
        // Standalone DinoForge checkout (outside DinoForgeOS superproject).
        return;
    }

    let profiles = [
        "qemu-x86_64.toml",
        "qemu-aarch64.toml",
        "qemu-riscv64.toml",
        "nintendo-switch-1.toml",
        "android-arm64-phone.toml",
        "moto-edge70-fusion.toml",
        "samsung-s25-ultra-sm-s938w.toml",
        "apple-m5-max.toml",
        "amd-strix-halo-395.toml",
    ];

    for profile in profiles {
        let manifest = MachineManifest::load(&droot.join("forge/profiles").join(profile)).unwrap();
        let expected = emit_sysconfig_toml(&manifest).unwrap();
        let checked_in_path = sysconfig_dir.join(profile);
        let actual = fs::read_to_string(&checked_in_path).unwrap_or_else(|e| {
            panic!(
                "missing checked-in baseline {}: {e}",
                checked_in_path.display()
            )
        });
        assert_eq!(
            actual, expected,
            "checked-in {} drifted from forge-codegen output",
            checked_in_path.display()
        );
    }
}
