//! Top-level machine crate, C++23 header, and `/config/*.toml` generation pipeline.

use crate::{
    device_table, emitters::boot, kernel_image, machine_cfg, sysconfig,
    user_config::DefaultUserConfig,
};
use anyhow::Result;
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub struct GeneratedCrates {
    pub machine_cfg_dir: PathBuf,
    pub kernel_image_dir: PathBuf,
    pub boot_cfg_dir: PathBuf,
    pub generated_include_dir: PathBuf,
    pub config_dir: PathBuf,
}

/// Generates `machine_cfg`, `kernel_image`, 1:1 C++23 `<dinoforge/devices.hpp>`, and
/// `/config/{devices,users,security}.toml` tailored strictly to `manifest`.
pub fn generate(
    manifest: &MachineManifest,
    repo_root: &Path,
    out_dir: &Path,
) -> Result<GeneratedCrates> {
    let default_user = crate::user_config::resolve_default_user(repo_root, out_dir);
    generate_with_user(manifest, repo_root, out_dir, &default_user)
}

/// Alias for [`generate`] preserving explicit orchestration naming.
pub fn generate_machine_crates(
    manifest: &MachineManifest,
    repo_root: &Path,
    out_dir: &Path,
) -> Result<GeneratedCrates> {
    generate(manifest, repo_root, out_dir)
}

/// Same as [`generate`], using an explicit [`DefaultUserConfig`] for `/config/users.toml`.
pub fn generate_with_user(
    manifest: &MachineManifest,
    repo_root: &Path,
    out_dir: &Path,
    default_user: &DefaultUserConfig,
) -> Result<GeneratedCrates> {
    let machine_cfg_dir = out_dir.join("machine_cfg");
    let kernel_image_dir = out_dir.join("kernel_image");
    let boot_cfg_dir = out_dir.join("boot_cfg");
    let generated_include_dir = out_dir.join("generated/include");
    let config_dir = out_dir.join("generated/config");
    let etc_dinoforge_dir = out_dir.join("generated/etc/dinoforge");

    fs::create_dir_all(machine_cfg_dir.join("src"))?;
    fs::create_dir_all(kernel_image_dir.join("src"))?;
    fs::create_dir_all(boot_cfg_dir.join("src"))?;
    fs::create_dir_all(generated_include_dir.join("dinoforge"))?;
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&etc_dinoforge_dir)?;

    machine_cfg::write_machine_cfg(manifest, repo_root, &machine_cfg_dir)?;
    kernel_image::write_kernel_image(manifest, repo_root, &machine_cfg_dir, &kernel_image_dir)?;
    boot::write_boot_cfg(manifest, repo_root, &boot_cfg_dir)?;
    device_table::write_cpp_and_config(manifest, &generated_include_dir, &config_dir, default_user)?;
    let sysconfig_toml = sysconfig::emit_sysconfig_toml(manifest)?;
    fs::write(config_dir.join("sysconfig.toml"), &sysconfig_toml)?;
    fs::write(etc_dinoforge_dir.join("sysconfig.toml"), &sysconfig_toml)?;

    Ok(GeneratedCrates {
        machine_cfg_dir,
        kernel_image_dir,
        boot_cfg_dir,
        generated_include_dir,
        config_dir,
    })
}
