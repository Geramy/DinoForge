//! Host hardware snapshot and `MachineManifest` construction.

mod builder;
mod drivers;
mod types;

pub use builder::{build_manifest_from_summary, compute_fingerprint};
pub use types::{HostHardwareSummary, detect_target_cpu};
