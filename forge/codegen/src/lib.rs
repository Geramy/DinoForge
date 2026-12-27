//! Modular CRTP code generator for DinoForgeOS machine crates (`machine_cfg`, `kernel_image`,
//! C++23 `<dinoforge/devices.hpp>`, and `/config/{devices,users,security}.toml`).

pub mod device_table;
pub mod emitters;
mod kernel_image;
mod machine_cfg;
pub mod user_config;

pub use device_table::classify_driver;
pub use emitters::{
    CodegenPipeline, DriverEmitter, EmitterChain, EmitterPipeline, EndEmitter, MachineEmitPlan,
};
pub use user_config::{
    DefaultUserConfig, parse_default_user_from_toml, resolve_default_user, sanitize_user_name,
};

use anyhow::Result;
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub struct GeneratedCrates {
    pub machine_cfg_dir: PathBuf,
    pub kernel_image_dir: PathBuf,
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
    let default_user = resolve_default_user(repo_root, out_dir);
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
    let generated_include_dir = out_dir.join("generated/include");
    let config_dir = out_dir.join("generated/config");

    fs::create_dir_all(machine_cfg_dir.join("src"))?;
    fs::create_dir_all(kernel_image_dir.join("src"))?;
    fs::create_dir_all(generated_include_dir.join("dinoforge"))?;
    fs::create_dir_all(&config_dir)?;

    machine_cfg::write_machine_cfg(manifest, repo_root, &machine_cfg_dir)?;
    kernel_image::write_kernel_image(manifest, repo_root, &machine_cfg_dir, &kernel_image_dir)?;
    device_table::write_cpp_and_config(manifest, &generated_include_dir, &config_dir, default_user)?;

    Ok(GeneratedCrates {
        machine_cfg_dir,
        kernel_image_dir,
        generated_include_dir,
        config_dir,
    })
}
