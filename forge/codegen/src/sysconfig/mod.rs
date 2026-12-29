//! Hardware-profile-scaled `SysConfigBlob` builder and `/etc/dinoforge/sysconfig.toml` emitter.

mod blob;
mod toml_emit;

pub use blob::{build_sysconfig_blob, build_sysconfig_blob_for_ram, resolve_profile_ram_bytes};
pub use toml_emit::{emit_sysconfig_toml, emit_sysconfig_toml_for_ram};
