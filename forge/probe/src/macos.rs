use crate::manifest_gen::HostHardwareSummary;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleSiliconGen {
    M1,
    M2,
    M3,
    M4,
    M5,
}

impl AppleSiliconGen {
    pub const fn target_cpu(self) -> &'static str {
        match self {
            Self::M1 => "apple-m1",
            Self::M2 => "apple-m2",
            Self::M3 => "apple-m3",
            Self::M4 | Self::M5 => "apple-m4",
        }
    }

    pub const fn gpu_isa(self) -> &'static str {
        match self {
            Self::M5 => "apple-m5-max-gpu",
            Self::M4 => "apple-agx-g16",
            Self::M3 => "apple-agx-g15",
            Self::M2 => "apple-agx-g14",
            Self::M1 => "apple-agx-g13",
        }
    }
}

/// Probes real macOS host hardware via `sysctl`, `ioreg`, and `system_profiler`.
pub fn probe_macos_hardware() -> HostHardwareSummary {
    let cpu_brand = sysctl_string("machdep.cpu.brand_string")
        .unwrap_or_else(|| format!("macos-{}", std::env::consts::ARCH));
    let total_ram_bytes = sysctl_u64("hw.memsize");
    let perf_cores = sysctl_u64("hw.perflevel0.physicalcpu").map(|v| v as usize);
    let eff_cores = sysctl_u64("hw.perflevel1.physicalcpu").map(|v| v as usize);
    let total_cores = sysctl_u64("hw.ncpu")
        .or_else(|| sysctl_u64("hw.physicalcpu"))
        .map(|v| v as usize)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        });
    let page_size = sysctl_u64("hw.pagesize")
        .map(|v| v as usize)
        .unwrap_or(if std::env::consts::ARCH == "aarch64" {
            16384
        } else {
            4096
        });

    let mut apple_gen = parse_macos_apple_generation(&cpu_brand);
    if apple_gen.is_none() && std::env::consts::ARCH == "aarch64" {
        // Fallback when sysctl brand string is unavailable in restricted sandboxes
        apple_gen = Some(AppleSiliconGen::M4);
    }

    let mut apple_gpu_cores = None;
    let mut apple_has_n1_wifi = matches!(apple_gen, Some(AppleSiliconGen::M5));
    let mut has_nvme = false;
    let mut has_wifi = false;
    let mut has_ethernet = false;

    // Gracefully probe `ioreg -r -c IOPlatformDevice -l` (may be unavailable in strict sandboxes)
    if let Ok(out) = Command::new("ioreg")
        .args(["-r", "-c", "IOPlatformDevice", "-l"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let parsed = parse_ioreg_platform_devices(&text);
        if apple_gpu_cores.is_none() {
            apple_gpu_cores = parsed.gpu_cores;
        }
        apple_has_n1_wifi |= parsed.has_n1_wifi;
        has_nvme |= parsed.has_nvme;
        has_wifi |= parsed.has_wifi;
        has_ethernet |= parsed.has_ethernet;
    }

    // Gracefully probe `system_profiler SPDisplaysDataType SPNVMeDataType -json`
    if let Ok(out) = Command::new("system_profiler")
        .args(["SPDisplaysDataType", "SPNVMeDataType", "-json"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(cores) = parse_spdisplays_gpu_cores(&text) {
            apple_gpu_cores = Some(cores);
        }
        if parse_spnvme_has_nvme(&text) {
            has_nvme = true;
        }
    }

    HostHardwareSummary {
        cpu_brand,
        total_cores,
        perf_cores,
        eff_cores,
        total_ram_bytes,
        page_size,
        numa_nodes: 1,
        has_acpi: std::env::consts::ARCH == "x86_64",
        dmi_vendor: Some("Apple".into()),
        dmi_product: None,
        apple_silicon_gen: apple_gen,
        apple_gpu_cores,
        apple_has_n1_wifi,
        has_nvme,
        has_wifi,
        has_ethernet,
        pci_devices: Vec::new(),
    }
}

fn sysctl_string(key: &str) -> Option<String> {
    let out = Command::new("sysctl").args(["-n", key]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn sysctl_u64(key: &str) -> Option<u64> {
    sysctl_string(key)?.parse::<u64>().ok()
}

/// Detects Apple Silicon generation (`M1`..`M5`) from `machdep.cpu.brand_string`.
pub fn parse_macos_apple_generation(brand: &str) -> Option<AppleSiliconGen> {
    let up = brand.to_ascii_uppercase();
    if !up.contains("APPLE") && !up.starts_with('M') {
        return None;
    }
    if up.contains("M5") {
        Some(AppleSiliconGen::M5)
    } else if up.contains("M4") {
        Some(AppleSiliconGen::M4)
    } else if up.contains("M3") {
        Some(AppleSiliconGen::M3)
    } else if up.contains("M2") {
        Some(AppleSiliconGen::M2)
    } else if up.contains("M1") {
        Some(AppleSiliconGen::M1)
    } else {
        None
    }
}

/// Parsed highlights from `ioreg -r -c IOPlatformDevice -l`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IoregSummary {
    pub gpu_cores: Option<u32>,
    pub has_n1_wifi: bool,
    pub has_nvme: bool,
    pub has_wifi: bool,
    pub has_ethernet: bool,
}

/// Parses `ioreg -r -c IOPlatformDevice -l` output for Apple Silicon GPU, NVMe, Wi-Fi, Ethernet.
pub fn parse_ioreg_platform_devices(ioreg_text: &str) -> IoregSummary {
    let mut sum = IoregSummary::default();
    let lower = ioreg_text.to_ascii_lowercase();
    if lower.contains("ans2") || lower.contains("nvme") || lower.contains("appleans") {
        sum.has_nvme = true;
    }
    if lower.contains("apple-n1") || lower.contains("applen1") {
        sum.has_n1_wifi = true;
        sum.has_wifi = true;
    }
    if lower.contains("wlan")
        || lower.contains("wifi")
        || lower.contains("airport")
        || lower.contains("bcm43")
    {
        sum.has_wifi = true;
    }
    if lower.contains("ethernet") || lower.contains("gbe") || lower.contains("aqc") {
        sum.has_ethernet = true;
    }
    for line in ioreg_text.lines() {
        if let Some(pos) = line.find("\"gpu-core-count\"")
            && let Some((_, rhs)) = line[pos..].split_once('=')
        {
            let digits: String = rhs
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse::<u32>()
                && n > 0
            {
                sum.gpu_cores = Some(n);
            }
        }
    }
    sum
}

/// Extracts `sppci_cores` from `system_profiler SPDisplaysDataType -json` output without needing serde_json.
pub fn parse_spdisplays_gpu_cores(json_text: &str) -> Option<u32> {
    let idx = json_text.find("\"sppci_cores\"")?;
    let rest = &json_text[idx + "\"sppci_cores\"".len()..];
    let (_, after_colon) = rest.split_once(':')?;
    let digits: String = after_colon
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok().filter(|&n| n > 0)
}

/// Detects whether `system_profiler SPNVMeDataType -json` reports any NVMe device.
pub fn parse_spnvme_has_nvme(json_text: &str) -> bool {
    if let Some(idx) = json_text.find("\"SPNVMeDataType\"") {
        let rest = &json_text[idx..];
        rest.contains("\"_items\"") || rest.contains("\"bsd_name\"") || rest.contains("APPLE SSD")
    } else {
        false
    }
}
