use crate::manifest_gen::HostHardwareSummary;
use crate::pci::scan_pci_sysfs_dir;
use std::path::Path;

/// Probes real Linux host hardware via `/sys/bus/pci`, `/proc/cpuinfo`, `/proc/meminfo`,
/// NUMA topology, ACPI tables, and DMI sysfs nodes.
pub fn probe_linux_hardware() -> HostHardwareSummary {
    let total_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let cpu_brand = read_linux_cpu_brand()
        .unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));
    let total_ram_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_bytes(&s));
    let numa_nodes = count_numa_nodes_in_dir(Path::new("/sys/devices/system/node"));
    let has_acpi = Path::new("/sys/firmware/acpi/tables").exists();
    let dmi_vendor = read_trimmed(Path::new("/sys/class/dmi/id/sys_vendor"));
    let dmi_product = read_trimmed(Path::new("/sys/class/dmi/id/product_name"))
        .or_else(|| read_trimmed(Path::new("/sys/class/dmi/id/board_name")));
    let pci_devices = scan_pci_sysfs_dir(Path::new("/sys/bus/pci/devices"));

    let has_nvme = pci_devices
        .iter()
        .any(|d| d.base_class() == 0x01 && d.subclass() == 0x08 && d.prog_if() == 0x02);
    let has_wifi = pci_devices
        .iter()
        .any(|d| d.base_class() == 0x02 && d.subclass() == 0x80);
    let has_ethernet = pci_devices
        .iter()
        .any(|d| d.base_class() == 0x02 && d.subclass() == 0x00);

    HostHardwareSummary {
        cpu_brand,
        total_cores,
        perf_cores: None,
        eff_cores: None,
        total_ram_bytes,
        page_size: 4096,
        numa_nodes,
        has_acpi,
        dmi_vendor,
        dmi_product,
        apple_silicon_gen: None,
        apple_gpu_cores: None,
        apple_has_n1_wifi: false,
        has_nvme,
        has_wifi,
        has_ethernet,
        pci_devices,
    }
}

fn read_linux_cpu_brand() -> Option<String> {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    for line in cpuinfo.lines() {
        if let Some(val) = line.strip_prefix("model name")
            && let Some((_, rest)) = val.split_once(':')
        {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parses `MemTotal: <N> kB` from Linux `/proc/meminfo` into total RAM bytes.
pub fn parse_meminfo_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

/// Counts NUMA node directories (`node0`, `node1`, ...) in `/sys/devices/system/node`.
pub fn count_numa_nodes_in_dir(node_dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(node_dir) else {
        return 1;
    };
    let count = rd
        .flatten()
        .filter(|ent| {
            ent.file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("node"))
                .is_some_and(|digits| {
                    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
                })
        })
        .count();
    count.max(1)
}

fn read_trimmed(path: &Path) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}
