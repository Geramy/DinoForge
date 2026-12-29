//! Host hardware probe snapshot types and identifier/CPU detection helpers.

use crate::macos::AppleSiliconGen;
use crate::pci::PciProbeDevice;
use forge_manifest::ArchKind;

/// Decoded host hardware snapshot from Linux sysfs/procfs or macOS sysctl/ioreg/system_profiler.
#[derive(Debug, Clone, Default)]
pub struct HostHardwareSummary {
    pub cpu_brand: String,
    pub total_cores: usize,
    pub perf_cores: Option<usize>,
    pub eff_cores: Option<usize>,
    pub total_ram_bytes: Option<u64>,
    pub page_size: usize,
    pub numa_nodes: usize,
    pub has_acpi: bool,
    pub dmi_vendor: Option<String>,
    pub dmi_product: Option<String>,
    pub apple_silicon_gen: Option<AppleSiliconGen>,
    pub apple_gpu_cores: Option<u32>,
    pub apple_has_n1_wifi: bool,
    pub has_nvme: bool,
    pub has_wifi: bool,
    pub has_ethernet: bool,
    pub pci_devices: Vec<PciProbeDevice>,
}

/// Maps host architecture, CPU brand string, and optional Apple Silicon generation to an LLVM `-C target-cpu` value.
pub fn detect_target_cpu(
    arch: ArchKind,
    brand: &str,
    apple_gen: Option<AppleSiliconGen>,
) -> String {
    if let Some(silicon_gen) = apple_gen {
        return silicon_gen.target_cpu().to_string();
    }
    let low = brand.to_ascii_lowercase();
    match arch {
        ArchKind::X86_64 => {
            if low.contains("ai max")
                || low.contains("ryzen ai 3")
                || low.contains("strix")
                || low.contains("ryzen 9 9")
                || low.contains("ryzen 7 9")
                || low.contains("epyc 9")
                || low.contains("znver5")
            {
                "znver5".to_string()
            } else if low.contains("ryzen 9 7")
                || low.contains("ryzen 7 7")
                || low.contains("znver4")
            {
                "znver4".to_string()
            } else if low.contains("ryzen") {
                "znver3".to_string()
            } else {
                "x86-64-v3".to_string()
            }
        }
        ArchKind::Aarch64 => "cortex-a72".to_string(),
        ArchKind::Riscv64 => "generic-rv64".to_string(),
    }
}

pub(super) fn sanitize_id(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
}
