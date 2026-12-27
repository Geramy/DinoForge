use std::path::Path;

/// Raw PCI device metadata discovered from Linux `/sys/bus/pci/devices/*` (or synthesized in tests).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PciProbeDevice {
    pub bdf: String,
    pub vendor_id: u16,
    pub device_id: u16,
    /// Full 24-bit PCI class code (`(base_class << 16) | (subclass << 8) | prog_if`).
    pub class_code: u32,
    /// Physical base address of BAR0 parsed from line 0 of `/sys/bus/pci/devices/<bdf>/resource`.
    pub bar0_phys: Option<u64>,
    /// Probed IRQ / GSI line parsed from `/sys/bus/pci/devices/<bdf>/irq`.
    pub irq: Option<u32>,
    /// Largest MMIO BAR size in MiB parsed from `resource` (useful for ReBAR detection).
    pub max_bar_mib: Option<u64>,
}

impl PciProbeDevice {
    #[inline]
    pub const fn base_class(&self) -> u8 {
        ((self.class_code >> 16) & 0xFF) as u8
    }

    #[inline]
    pub const fn subclass(&self) -> u8 {
        ((self.class_code >> 8) & 0xFF) as u8
    }

    #[inline]
    pub const fn prog_if(&self) -> u8 {
        (self.class_code & 0xFF) as u8
    }
}

/// Classification result for a single discovered PCI device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedPciDevice {
    /// Logical device prefix (`"gpu"`, `"npu"`, `"nvme"`, `"net"`, `"wlan"`, `"xhci"`, `"usb4"`, `"blk"`, `"disp"`).
    pub name_prefix: &'static str,
    /// DinoForgeOS driver identifier matching `forge/codegen` & `drivers/*`.
    pub driver: &'static str,
    /// Optional mount prefix (for storage devices) or interface prefix (for network devices).
    pub mount_prefix: Option<&'static str>,
    pub iface_prefix: Option<&'static str>,
    /// Optional Loom compiler target `(kind, isa)` if this device is a GPU/NPU accelerator.
    pub loom_target: Option<(&'static str, &'static str)>,
}

/// Classifies a PCI device by its 24-bit class code and vendor:device IDs.
pub fn classify_pci_device(dev: &PciProbeDevice) -> Option<ClassifiedPciDevice> {
    let base = dev.base_class();
    let sub = dev.subclass();
    let prog = dev.prog_if();

    // 1. NVMe Storage Controller: PCI class 01:08:02
    if base == 0x01 && sub == 0x08 && prog == 0x02 {
        return Some(ClassifiedPciDevice {
            name_prefix: "nvme",
            driver: "nvme",
            mount_prefix: Some("/volumes/nvme"),
            iface_prefix: None,
            loom_target: None,
        });
    }

    // 2. VirtIO Block (PCI 1AF4:1001 legacy / 1AF4:1042 modern)
    if dev.vendor_id == 0x1AF4 && matches!(dev.device_id, 0x1001 | 0x1042) {
        return Some(ClassifiedPciDevice {
            name_prefix: "blk",
            driver: "virtio-blk",
            mount_prefix: Some("/volumes/blk"),
            iface_prefix: None,
            loom_target: None,
        });
    }

    // 3. VirtIO GPU (PCI 1AF4:1050)
    if dev.vendor_id == 0x1AF4 && dev.device_id == 0x1050 {
        return Some(ClassifiedPciDevice {
            name_prefix: "disp",
            driver: "virtio-gpu",
            mount_prefix: None,
            iface_prefix: None,
            loom_target: None,
        });
    }

    // 4. AMD XDNA / XDNA2 NPU (1022:17f0, 1022:1502, AMD 11:80:*, or AMD 12:*:*)
    if dev.vendor_id == 0x1022
        && (matches!(dev.device_id, 0x1502 | 0x17F0)
            || (base == 0x11 && sub == 0x80)
            || base == 0x12)
    {
        return Some(ClassifiedPciDevice {
            name_prefix: "npu",
            driver: "amd-xdna2",
            mount_prefix: None,
            iface_prefix: None,
            loom_target: Some(("npu", "amd-xdna2")),
        });
    }

    // 5. AMD Audio Coprocessor ACP v6.x (1022:15e2 or AMD 04:80:*)
    if dev.vendor_id == 0x1022 && (dev.device_id == 0x15E2 || (base == 0x04 && sub == 0x80)) {
        return Some(ClassifiedPciDevice {
            name_prefix: "audio",
            driver: "amd-acp-v6",
            mount_prefix: None,
            iface_prefix: None,
            loom_target: None,
        });
    }

    // 6. Multimedia Audio / HD Audio Controller (04:03:*, ANY vendor — Intel, AMD, Realtek, NVIDIA)
    if base == 0x04 && sub == 0x03 {
        return Some(ClassifiedPciDevice {
            name_prefix: "audio",
            driver: "intel-hda",
            mount_prefix: None,
            iface_prefix: None,
            loom_target: None,
        });
    }

    // 7. AMD PSP / CCP Cryptographic Coprocessor (1022:* 10:80:*)
    if dev.vendor_id == 0x1022 && base == 0x10 && sub == 0x80 {
        return Some(ClassifiedPciDevice {
            name_prefix: "sec",
            driver: "amd-psp",
            mount_prefix: None,
            iface_prefix: None,
            loom_target: None,
        });
    }

    // 8. GPUs & Accelerators (Display class 0x03 or Processing Accelerator class 0x12)
    if base == 0x03 || base == 0x12 {
        match dev.vendor_id {
            // AMD RDNA 1-4 / CDNA 1-4 GPUs (standard PCI vendor 0x1002; also allow AMD 0x1022 03:00/03:80)
            0x1002 => {
                let (driver, isa) = classify_amd_gpu(dev.device_id, base);
                return Some(ClassifiedPciDevice {
                    name_prefix: "gpu",
                    driver,
                    mount_prefix: None,
                    iface_prefix: None,
                    loom_target: Some(("gpu", isa)),
                });
            }
            0x1022 if base == 0x03 && matches!(sub, 0x00 | 0x80) => {
                let (driver, isa) = classify_amd_gpu(dev.device_id, base);
                return Some(ClassifiedPciDevice {
                    name_prefix: "gpu",
                    driver,
                    mount_prefix: None,
                    iface_prefix: None,
                    loom_target: Some(("gpu", isa)),
                });
            }
            // NVIDIA GPUs (GeForce / RTX / Hopper / Blackwell)
            0x10DE => {
                return Some(ClassifiedPciDevice {
                    name_prefix: "gpu",
                    driver: "nvidia-gpu",
                    mount_prefix: None,
                    iface_prefix: None,
                    loom_target: Some(("gpu", "nvptx64")),
                });
            }
            // Intel Arc / Xe / Iris GPUs
            0x8086 => {
                return Some(ClassifiedPciDevice {
                    name_prefix: "gpu",
                    driver: "intel-xe-gpu",
                    mount_prefix: None,
                    iface_prefix: None,
                    loom_target: Some(("gpu", "spirv64")),
                });
            }
            _ => {}
        }
    }

    // 9. Ethernet Controllers (class 0x02, subclass 0x00)
    if base == 0x02 && sub == 0x00 {
        if dev.vendor_id == 0x1AF4 && matches!(dev.device_id, 0x1000 | 0x1041) {
            return Some(ClassifiedPciDevice {
                name_prefix: "net",
                driver: "virtio-net",
                mount_prefix: None,
                iface_prefix: Some("eth"),
                loom_target: None,
            });
        }
        if dev.vendor_id == 0x8086
            && matches!(
                dev.device_id,
                0x100E | 0x10D3 | 0x10EA | 0x1502 | 0x153A | 0x15B7 | 0x15B8 | 0x15BC
            )
        {
            return Some(ClassifiedPciDevice {
                name_prefix: "net",
                driver: "e1000e",
                mount_prefix: None,
                iface_prefix: Some("eth"),
                loom_target: None,
            });
        }
        return Some(ClassifiedPciDevice {
            name_prefix: "net",
            driver: "eth-universal",
            mount_prefix: None,
            iface_prefix: Some("eth"),
            loom_target: None,
        });
    }

    // 10. Wi-Fi Controllers (class 0x02, subclass 0x80 Network Other / Wireless)
    if base == 0x02 && sub == 0x80 {
        return Some(ClassifiedPciDevice {
            name_prefix: "wlan",
            driver: "wifi-universal",
            mount_prefix: None,
            iface_prefix: Some("wlan"),
            loom_target: None,
        });
    }

    // 11. USB xHCI (0C:03:30) and USB4 / Thunderbolt Host Router (0C:03:40)
    if base == 0x0C && sub == 0x03 {
        if prog == 0x30 {
            return Some(ClassifiedPciDevice {
                name_prefix: "xhci",
                driver: "usb-xhci",
                mount_prefix: None,
                iface_prefix: None,
                loom_target: None,
            });
        }
        if prog == 0x40 {
            return Some(ClassifiedPciDevice {
                name_prefix: "usb4",
                driver: "usb4",
                mount_prefix: None,
                iface_prefix: None,
                loom_target: None,
            });
        }
    }

    None
}

fn classify_amd_gpu(device_id: u16, base_class: u8) -> (&'static str, &'static str) {
    match device_id {
        // Strix Halo (RDNA 3.5 gfx1151)
        0x1586 => ("amdgpu-gfx1151", "gfx1151"),
        // Strix Point (RDNA 3.5 gfx1150)
        0x150E => ("amdgpu-gfx1150", "gfx1150"),
        // RDNA 4 (Navi 48 / 44 gfx1201)
        0x7550..=0x759F => ("amdgpu-gfx1201", "gfx1201"),
        // RDNA 3 (Navi 31/32/33 gfx1100)
        0x744C | 0x747E | 0x7480 => ("amdgpu-gfx1100", "gfx1100"),
        // RDNA 2 (Navi 21/22/23 gfx1030)
        0x73BF | 0x73DF | 0x73FF => ("amdgpu-gfx1030", "gfx1030"),
        // RDNA 1 (Navi 10 gfx1010)
        0x7310 | 0x731F => ("amdgpu-gfx1010", "gfx1010"),
        // CDNA 4 (MI350X gfx950)
        0x75A0..=0x75AF => ("amdgpu-gfx950", "gfx950"),
        // CDNA 3 (MI300A/MI300X/MI325X gfx942)
        0x74A0..=0x74AF => ("amdgpu-gfx942", "gfx942"),
        // CDNA 2 (MI210/MI250X gfx90a)
        0x7408 | 0x740C | 0x740F => ("amdgpu-gfx90a", "gfx90a"),
        // CDNA 1 (MI100 gfx908)
        0x738C | 0x738E => ("amdgpu-gfx908", "gfx908"),
        _ if base_class == 0x12 => ("amdgpu-gfx942", "gfx942"),
        _ => ("amdgpu-gfx1151", "gfx1151"),
    }
}

/// Scans a Linux PCI sysfs directory (`/sys/bus/pci/devices`) reading `vendor`, `device`,
/// `class`, `irq`, and `resource` (BAR0 physical base + max MMIO BAR size) for every enumerated PCI function.
pub fn scan_pci_sysfs_dir(pci_dir: &Path) -> Vec<PciProbeDevice> {
    let Ok(rd) = std::fs::read_dir(pci_dir) else {
        return Vec::new();
    };
    let mut devs = Vec::new();
    for ent in rd.flatten() {
        let dev_dir = ent.path();
        let Some(bdf) = ent.file_name().to_str().map(String::from) else {
            continue;
        };
        let Some(vendor_id) = read_hex_u32(&dev_dir.join("vendor")).map(|v| v as u16) else {
            continue;
        };
        let Some(device_id) = read_hex_u32(&dev_dir.join("device")).map(|v| v as u16) else {
            continue;
        };
        let Some(class_code) = read_hex_u32(&dev_dir.join("class")) else {
            continue;
        };
        let resource_txt = std::fs::read_to_string(dev_dir.join("resource")).ok();
        let bar0_phys = resource_txt
            .as_deref()
            .and_then(parse_pci_resource_bar0_phys);
        let max_bar_mib = resource_txt
            .as_deref()
            .and_then(parse_pci_resource_max_bar_mib);
        let irq = read_dec_u32(&dev_dir.join("irq")).filter(|&v| v > 0);

        devs.push(PciProbeDevice {
            bdf,
            vendor_id,
            device_id,
            class_code: class_code & 0x00FF_FFFF,
            bar0_phys,
            irq,
            max_bar_mib,
        });
    }
    devs.sort_by(|a, b| a.bdf.cmp(&b.bdf));
    devs
}

/// Parses line 0 of Linux `/sys/bus/pci/devices/<bdf>/resource` (`start end flags`)
/// and returns the physical MMIO base address of BAR0 if populated.
pub fn parse_pci_resource_bar0_phys(resource_txt: &str) -> Option<u64> {
    let line0 = resource_txt.lines().next()?;
    let mut parts = line0.split_whitespace();
    let start = parse_hex_u64(parts.next()?).ok()?;
    let end = parse_hex_u64(parts.next()?).ok()?;
    let flags = parse_hex_u64(parts.next()?).ok()?;
    // IORESOURCE_MEM = 0x200
    if (flags & 0x200) != 0 && start != 0 && end > start {
        Some(start)
    } else {
        None
    }
}

/// Parses Linux `/sys/bus/pci/devices/<bdf>/resource` lines (`start end flags`) and returns
/// the largest MMIO BAR size in MiB.
pub fn parse_pci_resource_max_bar_mib(resource_txt: &str) -> Option<u64> {
    let mut max_bytes = 0u64;
    for line in resource_txt.lines().take(6) {
        let mut parts = line.split_whitespace();
        let Some(start_s) = parts.next() else {
            continue;
        };
        let Some(end_s) = parts.next() else {
            continue;
        };
        let Some(flags_s) = parts.next() else {
            continue;
        };
        let Ok(start) = parse_hex_u64(start_s) else {
            continue;
        };
        let Ok(end) = parse_hex_u64(end_s) else {
            continue;
        };
        let Ok(flags) = parse_hex_u64(flags_s) else {
            continue;
        };
        // IORESOURCE_MEM = 0x200
        if (flags & 0x200) != 0 && end > start {
            let size = (end - start).saturating_add(1);
            if size > max_bytes {
                max_bytes = size;
            }
        }
    }
    if max_bytes >= 1024 * 1024 {
        Some(max_bytes / (1024 * 1024))
    } else {
        None
    }
}

fn read_dec_u32(path: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(path).ok()?;
    raw.trim().parse::<u32>().ok()
}

fn read_hex_u32(path: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_hex_u64(raw.trim()).ok().map(|v| v as u32)
}

fn parse_hex_u64(s: &str) -> std::result::Result<u64, std::num::ParseIntError> {
    let cleaned = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(cleaned, 16)
}
