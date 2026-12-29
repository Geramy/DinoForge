//! PCI and Apple Silicon fixed/hotplug/Loom driver discovery helpers.

use super::types::HostHardwareSummary;
use crate::macos::AppleSiliconGen;
use crate::pci::{PciProbeDevice, classify_pci_device};
use forge_manifest::{FixedDriver, LoomTarget};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn collect_pci_drivers(
    pci_devices: &[PciProbeDevice],
    fixed: &mut Vec<FixedDriver>,
    loom_targets: &mut Vec<LoomTarget>,
    hotplug_classes: &mut BTreeSet<String>,
) {
    let mut counters: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut pci_sorted = pci_devices.to_vec();
    pci_sorted.sort_by(|a, b| a.bdf.cmp(&b.bdf));

    for dev in &pci_sorted {
        let Some(cls) = classify_pci_device(dev) else {
            continue;
        };
        let idx = *counters.entry(cls.name_prefix).or_insert(0);
        *counters.get_mut(cls.name_prefix).unwrap() += 1;

        let name = format!("{}{}", cls.name_prefix, idx);
        let mount = cls.mount_prefix.map(|p| format!("{p}{idx}"));
        let iface = cls.iface_prefix.map(|p| format!("{p}{idx}"));
        let max_rebar_mib = if cls.name_prefix == "gpu" {
            dev.max_bar_mib.filter(|&m| m >= 256)
        } else {
            None
        };

        if cls.driver == "usb4" {
            hotplug_classes.insert("usb4-v2".into());
            hotplug_classes.insert("thunderbolt-5".into());
        }

        if let Some((kind, isa)) = cls.loom_target {
            loom_targets.push(LoomTarget {
                name: name.clone(),
                kind: kind.into(),
                isa: isa.into(),
            });
        }

        let opt_bdf = if dev.bdf.is_empty() {
            None
        } else {
            Some(dev.bdf.clone())
        };

        fixed.push(FixedDriver {
            name,
            driver: cls.driver.into(),
            bus: "pci".into(),
            base: dev.bar0_phys,
            irq: dev.irq,
            bdf: opt_bdf.clone(),
            pci_vendor: Some(dev.vendor_id),
            pci_device: Some(dev.device_id),
            firmware: None,
            pci_bdf: opt_bdf.clone(),
            vendor_id: Some(dev.vendor_id),
            device_id: Some(dev.device_id),
            max_rebar_mib,
            mount,
            iface,
        });

        if dev.base_class() == 0x03
            && matches!(
                cls.driver,
                "amdgpu-gfx1151" | "amdgpu-gfx1150" | "amdgpu-gfx1201"
            )
        {
            let disp_idx = *counters.entry("display").or_insert(0);
            *counters.get_mut("display").unwrap() += 1;
            fixed.push(FixedDriver {
                name: format!("display{disp_idx}"),
                driver: "amd-dcn35".into(),
                bus: "pci".into(),
                base: dev.bar0_phys,
                irq: dev.irq,
                bdf: opt_bdf.clone(),
                pci_vendor: Some(dev.vendor_id),
                pci_device: Some(dev.device_id),
                firmware: None,
                pci_bdf: opt_bdf,
                vendor_id: Some(dev.vendor_id),
                device_id: Some(dev.device_id),
                max_rebar_mib: None,
                mount: None,
                iface: None,
            });
        }
    }
}

pub(super) fn append_apple_soc_drivers(
    apple_gen: AppleSiliconGen,
    hw: &HostHardwareSummary,
    fixed: &mut Vec<FixedDriver>,
    loom_targets: &mut Vec<LoomTarget>,
    hotplug_classes: &mut BTreeSet<String>,
) {
    let wifi_driver = if matches!(apple_gen, AppleSiliconGen::M5) || hw.apple_has_n1_wifi {
        "apple-n1"
    } else {
        "wifi-universal"
    };

    fixed.push(FixedDriver {
        name: "gpu0".into(),
        driver: "apple-m5-gpu".into(),
        bus: "soc".into(),
        max_rebar_mib: hw.total_ram_bytes.map(|b| b / (1024 * 1024)),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "npu0".into(),
        driver: "apple-ane".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "sec0".into(),
        driver: "apple-sep".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "storage0".into(),
        driver: "apple-ans2".into(),
        bus: "soc".into(),
        mount: Some("/".into()),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "wifi0".into(),
        driver: wifi_driver.into(),
        bus: "soc".into(),
        iface: Some("wlan0".into()),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "display0".into(),
        driver: "apple-dcp".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "audio0".into(),
        driver: "apple-mca".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "power0".into(),
        driver: "apple-smc".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "hid0".into(),
        driver: "apple-spi-hid".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "cam0".into(),
        driver: "apple-isp".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "fp0".into(),
        driver: "apple-touch-id".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    fixed.push(FixedDriver {
        name: "usb4_0".into(),
        driver: "usb4".into(),
        bus: "soc".into(),
        ..Default::default()
    });
    if hw.has_ethernet {
        fixed.push(FixedDriver {
            name: "net0".into(),
            driver: "eth-universal".into(),
            bus: "pci".into(),
            iface: Some("eth0".into()),
            ..Default::default()
        });
    }
    loom_targets.push(LoomTarget {
        name: "gpu0".into(),
        kind: "gpu".into(),
        isa: apple_gen.gpu_isa().into(),
    });
    loom_targets.push(LoomTarget {
        name: "npu0".into(),
        kind: "npu".into(),
        isa: "apple-ane".into(),
    });
    hotplug_classes.insert("usb4-v2".into());
    hotplug_classes.insert("thunderbolt-5".into());
}
