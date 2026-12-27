//! Machine manifest schema, fixed/hotplug driver descriptors, validation, and BLAKE3 fingerprinting.

pub mod drivers;
pub mod fingerprint;
pub mod schema;

pub use drivers::{DriversSection, FixedDriver, HotplugDrivers};
pub use schema::{
    ArchKind, BootSection, CpuSection, CpuTopologySection, FingerprintModeCfg, FormFactorCfg,
    LoomSection, LoomTarget, MachineManifest, MachineSection, MemorySection, NetworkSection,
    PcieSection, SUPPORTED_SCHEMA_VERSION, StorageSection,
};
