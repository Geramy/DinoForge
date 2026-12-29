//! Modular CRTP code generator for DinoForgeOS machine crates (`machine_cfg`, `kernel_image`,
//! C++23 `<dinoforge/devices.hpp>`, `/config/{devices,users,security,sysconfig}.toml`,
//! and `/etc/dinoforge/sysconfig.toml`).

pub mod device_table;
pub mod emitters;
mod kernel_image;
mod machine_cfg;
mod pipeline;
pub mod sysconfig;
pub mod user_config;

pub use device_table::classify_driver;
pub use emitters::boot::{emit_boot_config_rs, write_boot_cfg};
pub use emitters::{
    CodegenPipeline, DriverEmitter, EmitterChain, EmitterPipeline, EndEmitter, MachineEmitPlan,
};
pub use pipeline::{GeneratedCrates, generate, generate_machine_crates, generate_with_user};
pub use sysconfig::{
    build_sysconfig_blob, build_sysconfig_blob_for_ram, emit_sysconfig_toml,
    emit_sysconfig_toml_for_ram, resolve_profile_ram_bytes,
};
pub use user_config::{
    DefaultUserConfig, parse_default_user_from_toml, resolve_default_user, sanitize_user_name,
};
