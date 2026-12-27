use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriversSection {
    #[serde(default)]
    pub fixed: Vec<FixedDriver>,
    #[serde(default)]
    pub hotplug: HotplugDrivers,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedDriver {
    pub name: String,
    pub driver: String,
    pub bus: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub irq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_vendor: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_device: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_bdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rebar_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
}

impl FixedDriver {
    /// Returns the PCIe Bus:Device.Function address, preferring `bdf` over legacy `pci_bdf`.
    pub fn effective_bdf(&self) -> Option<&str> {
        self.bdf.as_deref().or(self.pci_bdf.as_deref())
    }

    /// Returns the PCI vendor ID, preferring `pci_vendor` over legacy `vendor_id`.
    pub fn effective_pci_vendor(&self) -> Option<u16> {
        self.pci_vendor.or(self.vendor_id)
    }

    /// Returns the PCI device ID, preferring `pci_device` over legacy `device_id`.
    pub fn effective_pci_device(&self) -> Option<u16> {
        self.pci_device.or(self.device_id)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotplugDrivers {
    #[serde(default)]
    pub classes: Vec<String>,
}
