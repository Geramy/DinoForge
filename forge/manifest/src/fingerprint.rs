use crate::drivers::FixedDriver;
use crate::schema::{ArchKind, MachineManifest, SUPPORTED_SCHEMA_VERSION};
use anyhow::{Context, Result, bail};
use std::path::Path;

impl MachineManifest {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read machine manifest {}", path.display()))?;
        let manifest: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse machine manifest {}", path.display()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            bail!(
                "unsupported schema_version {} (expected {})",
                self.schema_version,
                SUPPORTED_SCHEMA_VERSION
            );
        }
        if self.machine.id.is_empty() {
            bail!("machine.id must not be empty");
        }
        if self.cpu.cores == 0 {
            bail!("cpu.cores must be >= 1");
        }
        if !self.cpu.page_size.is_power_of_two() || self.cpu.page_size < 4096 {
            bail!("cpu.page_size must be a power of two >= 4096");
        }
        if self.boot.psci_conduit.is_some() && self.machine.arch != ArchKind::Aarch64 {
            bail!("boot.psci_conduit requires aarch64");
        }
        if !matches!(
            self.boot.protocol.as_str(),
            "uefi" | "hekate-l4t" | "android-abl" | "m1n1" | "opensbi"
        ) {
            bail!(
                "unsupported boot.protocol '{}' (expected uefi, hekate-l4t, android-abl, m1n1, or opensbi)",
                self.boot.protocol
            );
        }
        Ok(())
    }

    pub fn kernel_cores_mask(&self) -> u64 {
        cores_to_mask(&self.cpu.topology.kernel_cores)
    }

    pub fn user_cores_mask(&self) -> u64 {
        cores_to_mask(&self.cpu.topology.user_cores)
    }

    pub fn has_fixed_driver(&self, driver_name: &str) -> bool {
        self.drivers.fixed.iter().any(|d| d.driver == driver_name)
    }

    pub fn fixed_driver(&self, driver_name: &str) -> Option<&FixedDriver> {
        self.drivers.fixed.iter().find(|d| d.driver == driver_name)
    }

    pub fn to_toml_pretty(&self) -> Result<String> {
        toml::to_string_pretty(self).context("failed to serialize machine manifest to TOML")
    }

    /// Computes a deterministic BLAKE3 fingerprint over architecture, target CPU, and sorted
    /// fixed PCIe vendor:device pairs (ignoring BAR sizes / MMIO bases for ReBAR tolerance).
    pub fn compute_relaxed_fingerprint(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"dinoforge-fp-v1:");
        hasher.update(self.machine.arch.as_str().as_bytes());
        hasher.update(b":");
        hasher.update(self.machine.target_cpu.as_bytes());

        let mut seen_bdfs = std::collections::BTreeSet::new();
        let mut pci_ids: Vec<(u16, u16)> = self
            .drivers
            .fixed
            .iter()
            .filter_map(|d| {
                let vid = d.effective_pci_vendor()?;
                let did = d.effective_pci_device()?;
                if let Some(bdf) = d.effective_bdf()
                    && !seen_bdfs.insert(bdf)
                {
                    return None;
                }
                Some((vid, did))
            })
            .collect();
        pci_ids.sort_unstable();
        for (vid, did) in pci_ids {
            hasher.update(&vid.to_le_bytes());
            hasher.update(&did.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

fn cores_to_mask(cores: &[u32]) -> u64 {
    let mut mask = 0u64;
    for &c in cores {
        if c < 64 {
            mask |= 1u64 << c;
        }
    }
    mask
}
