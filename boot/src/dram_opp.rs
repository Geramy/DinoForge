//! Generalized UEFI Bootloader `DramOppTable` (`DFEMC001`) builder.
//!
//! Maps firmware-owned DDR5 / LPDDR5X memory P-states (AMD Strix Halo SMU / ACPI or generic
//! UEFI / SMBIOS Type 17 discovered speeds) into the universal `runtime_abi::DramOppTable`
//! handoff structure (`DRAM_OPP_FLAG_FIRMWARE_OWNED | DRAM_OPP_FLAG_TRAINED`).

use runtime_abi::{
    DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_FIRMWARE_OWNED, DRAM_OPP_FLAG_TRAINED, DramOppEntry,
    DramOppTable, DramPlatformKind,
};

/// Nominal UEFI DDR5/LPDDR5X memory clock step (`800 MHz`).
pub const UEFI_STEP_KHZ_NOMINAL: u32 = 800_000;

/// Default AMD Strix Halo LPDDR5X-8000 firmware P-state clock ladder (`800..=4000 MHz`).
pub const UEFI_AMD_STRIX_HALO_OPPS_KHZ: [u32; 5] =
    [800_000, 1_600_000, 2_400_000, 3_200_000, 4_000_000];

/// Default generic UEFI DDR4/DDR5 firmware P-state clock ladder (`800..=2400 MHz`).
pub const UEFI_GENERIC_OPPS_KHZ: [u32; 3] = [800_000, 1_600_000, 2_400_000];

/// Classifies the UEFI DRAM backend from CPUID vendor bytes and optional `MACHINE.TOML`.
pub fn classify_uefi_dram_platform(
    cpu_vendor: &[u8],
    machine_toml: Option<&[u8]>,
) -> DramPlatformKind {
    if cpu_vendor.starts_with(b"AuthenticAMD") {
        return DramPlatformKind::AmdSmuUefi;
    }
    if let Some(bytes) = machine_toml
        && let Ok(text) = core::str::from_utf8(bytes)
        && (contains_ascii_ci(text, "amd")
            || contains_ascii_ci(text, "strix-halo")
            || contains_ascii_ci(text, "ryzen"))
    {
        return DramPlatformKind::AmdSmuUefi;
    }
    DramPlatformKind::GenericUefi
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
    }
    false
}

/// Parses an SMBIOS structure table stream for the maximum populated Type 17 Memory Device
/// configured transfer rate in MT/s (e.g. `8000` for LPDDR5X-8000, `4800` for DDR5-4800).
pub fn parse_smbios_max_memory_mts(structures: &[u8]) -> Option<u32> {
    let mut off = 0usize;
    let mut max_mts: Option<u32> = None;
    let mut visited = 0usize;

    while off + 4 <= structures.len() && visited < 512 {
        let ty = structures[off];
        let len = structures[off + 1] as usize;
        if len < 4 || off + len > structures.len() {
            break;
        }
        visited += 1;

        if ty == 127 {
            break;
        }
        if ty == 17 && len >= 0x17 {
            let size_field = u16::from_le_bytes([structures[off + 0x0C], structures[off + 0x0D]]);
            if size_field != 0 {
                let mut speed = if len >= 0x22 {
                    u16::from_le_bytes([structures[off + 0x20], structures[off + 0x21]]) as u32
                } else {
                    0
                };
                if speed == 0xFFFF && len >= 0x5C {
                    speed = u32::from_le_bytes([
                        structures[off + 0x58],
                        structures[off + 0x59],
                        structures[off + 0x5A],
                        structures[off + 0x5B],
                    ]);
                }
                if speed == 0 {
                    speed = u16::from_le_bytes([structures[off + 0x15], structures[off + 0x16]]) as u32;
                }
                if (400..=16_000).contains(&speed) {
                    max_mts = Some(max_mts.map_or(speed, |cur| cur.max(speed)));
                }
            }
        }

        // Advance past formatted area and NUL-NUL terminated string table.
        let mut cur = off + len;
        while cur + 1 < structures.len() {
            if structures[cur] == 0 && structures[cur + 1] == 0 {
                cur += 2;
                break;
            }
            cur += 1;
        }
        if cur <= off + len {
            break;
        }
        off = cur;
    }
    max_mts
}

/// Builds a CRC32-sealed [`DramOppTable`] for UEFI laptops, desktops, and VMs.
pub fn build_uefi_dram_opp_table(
    platform: DramPlatformKind,
    ram_size_mb: u32,
    smbios_max_mts: Option<u32>,
) -> DramOppTable {
    let mut table = DramOppTable::new(platform, 0, ram_size_mb.max(256), UEFI_STEP_KHZ_NOMINAL);

    let mut freqs = [0u32; 8];
    let mut count = 0usize;

    if let Some(mts) = smbios_max_mts {
        // DDR/LPDDR transfer rate (MT/s) = 2 * bus clock (MHz).
        let max_khz = (mts / 2).saturating_mul(1000);
        if (1_600_000..=8_000_000).contains(&max_khz) {
            let mut f = UEFI_STEP_KHZ_NOMINAL;
            while f < max_khz && count + 1 < freqs.len() {
                freqs[count] = f;
                count += 1;
                f += UEFI_STEP_KHZ_NOMINAL;
            }
            freqs[count] = max_khz;
            count += 1;
        }
    }

    if count == 0 {
        let default_slice: &[u32] = match platform {
            DramPlatformKind::AmdSmuUefi => &UEFI_AMD_STRIX_HALO_OPPS_KHZ,
            _ => &UEFI_GENERIC_OPPS_KHZ,
        };
        for &f in default_slice {
            freqs[count] = f;
            count += 1;
        }
    }

    let highest_idx = count.saturating_sub(1);
    for (idx, &freq_khz) in freqs[..count].iter().enumerate() {
        let mut entry = DramOppEntry::zeroed();
        entry.freq_khz = freq_khz;
        entry.vdd_core_mv = (800u16 + (idx as u16) * 75).min(1100);
        entry.fsp_op = u8::from(freq_khz > 1_600_000);
        entry.flags = DRAM_OPP_FLAG_FIRMWARE_OWNED | DRAM_OPP_FLAG_TRAINED;
        if idx == highest_idx {
            entry.flags |= DRAM_OPP_FLAG_BOOT_ACTIVE;
        }
        entry.transition_us = 100;
        // Firmware-owned P-state index (0 = highest performance P0 on AMD SMU/ACPI).
        entry.pll_divm = (highest_idx - idx) as u32;
        table.push_opp(entry);
    }

    table.active_opp_idx = highest_idx as u8;
    table.seal();
    table
}
