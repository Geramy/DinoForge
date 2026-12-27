/// Minimal `#![no_std]` ACPI RSDP -> XSDT/RSDT -> MCFG (and generic SDT) parser with strict
/// ACPI byte-sum checksum verification.

#[repr(C, packed)]
struct RsdpV1 {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_addr: u32,
}

#[repr(C, packed)]
struct RsdpV2 {
    v1: RsdpV1,
    length: u32,
    xsdt_addr: u64,
    ext_checksum: u8,
    reserved: [u8; 3],
}

#[repr(C, packed)]
struct SdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: u32,
    creator_revision: u32,
}

#[repr(C, packed)]
struct McfgEntry {
    base_addr: u64,
    segment_group: u16,
    start_bus: u8,
    end_bus: u8,
    reserved: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcamRegion {
    pub base_phys: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// Returns `true` iff the wrapping byte sum of `bytes` equals 0 (ACPI 6.5 Section 5.2.6).
#[inline]
pub fn acpi_checksum_valid(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

unsafe fn ptr_checksum_valid(ptr: *const u8, len: usize) -> bool {
    if ptr.is_null() || len == 0 {
        return false;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    acpi_checksum_valid(slice)
}

unsafe fn validate_sdt(table_virt: u64, expected_sig: Option<&[u8; 4]>) -> Option<usize> {
    let hdr_size = core::mem::size_of::<SdtHeader>();
    let hdr = unsafe { &*(table_virt as *const SdtHeader) };
    let total_len = hdr.length as usize;
    if total_len < hdr_size || total_len > (16 * 1024 * 1024) {
        return None;
    }
    if let Some(sig) = expected_sig
        && &hdr.signature != sig
    {
        return None;
    }
    if !unsafe { ptr_checksum_valid(table_virt as *const u8, total_len) } {
        return None;
    }
    Some(total_len)
}

/// Locates any checksum-verified ACPI SDT table matching 4-byte `sig` via RSDP -> XSDT/RSDT.
///
/// # Safety
/// `rsdp_phys` and all referenced ACPI tables must be accessible via `hhdm_offset`.
pub unsafe fn find_acpi_table(rsdp_phys: u64, hhdm_offset: u64, sig: &[u8; 4]) -> Option<u64> {
    if rsdp_phys == 0 {
        return None;
    }
    let rsdp_virt = hhdm_offset.checked_add(rsdp_phys)?;
    let rsdp = unsafe { &*(rsdp_virt as *const RsdpV1) };
    if &rsdp.signature != b"RSD PTR " {
        return None;
    }
    if !unsafe { ptr_checksum_valid(rsdp_virt as *const u8, core::mem::size_of::<RsdpV1>()) } {
        return None;
    }

    if rsdp.revision >= 2 {
        let rsdp2 = unsafe { &*(rsdp_virt as *const RsdpV2) };
        let len = rsdp2.length as usize;
        if len < core::mem::size_of::<RsdpV2>() || len > 4096 {
            return None;
        }
        if !unsafe { ptr_checksum_valid(rsdp_virt as *const u8, len) } {
            return None;
        }
        let xsdt_phys = rsdp2.xsdt_addr;
        if let Some(tbl) = unsafe { find_table_in_xsdt(xsdt_phys, hhdm_offset, sig) } {
            return Some(tbl);
        }
    }

    let rsdt_phys = rsdp.rsdt_addr as u64;
    unsafe { find_table_in_rsdt(rsdt_phys, hhdm_offset, sig) }
}

/// Parses ACPI RSDP -> XSDT (or RSDT) -> MCFG (verifying all checksums) and returns the first
/// PCIe ECAM region.
///
/// # Safety
/// `rsdp_phys` and the referenced ACPI tables must be accessible via `hhdm_offset`.
pub unsafe fn find_pcie_ecam(rsdp_phys: u64, hhdm_offset: u64) -> Option<EcamRegion> {
    let mcfg_phys = unsafe { find_acpi_table(rsdp_phys, hhdm_offset, b"MCFG") }?;
    let mcfg_virt = hhdm_offset.checked_add(mcfg_phys)?;
    let total_len = unsafe { validate_sdt(mcfg_virt, Some(b"MCFG")) }?;
    let entries_off = core::mem::size_of::<SdtHeader>() + 8; // 8-byte reserved field in MCFG
    if total_len < entries_off + core::mem::size_of::<McfgEntry>() {
        return None;
    }
    let entry_ptr = (mcfg_virt + entries_off as u64) as *const McfgEntry;
    let entry = unsafe { core::ptr::read_unaligned(entry_ptr) };

    Some(EcamRegion {
        base_phys: entry.base_addr,
        segment: entry.segment_group,
        start_bus: entry.start_bus,
        end_bus: entry.end_bus,
    })
}

unsafe fn find_table_in_xsdt(xsdt_phys: u64, hhdm_offset: u64, sig: &[u8; 4]) -> Option<u64> {
    if xsdt_phys == 0 {
        return None;
    }
    let xsdt_virt = hhdm_offset.checked_add(xsdt_phys)?;
    let total_len = unsafe { validate_sdt(xsdt_virt, Some(b"XSDT")) }?;
    let hdr_size = core::mem::size_of::<SdtHeader>();
    let count = (total_len - hdr_size) / 8;
    let entries_base = xsdt_virt + hdr_size as u64;
    for i in 0..count {
        let tbl_phys =
            unsafe { core::ptr::read_unaligned((entries_base + (i * 8) as u64) as *const u64) };
        if tbl_phys == 0 {
            continue;
        }
        let Some(tbl_virt) = hhdm_offset.checked_add(tbl_phys) else {
            continue;
        };
        if unsafe { validate_sdt(tbl_virt, Some(sig)) }.is_some() {
            return Some(tbl_phys);
        }
    }
    None
}

unsafe fn find_table_in_rsdt(rsdt_phys: u64, hhdm_offset: u64, sig: &[u8; 4]) -> Option<u64> {
    if rsdt_phys == 0 {
        return None;
    }
    let rsdt_virt = hhdm_offset.checked_add(rsdt_phys)?;
    let total_len = unsafe { validate_sdt(rsdt_virt, Some(b"RSDT")) }?;
    let hdr_size = core::mem::size_of::<SdtHeader>();
    let count = (total_len - hdr_size) / 4;
    let entries_base = rsdt_virt + hdr_size as u64;
    for i in 0..count {
        let tbl_phys =
            unsafe { core::ptr::read_unaligned((entries_base + (i * 4) as u64) as *const u32) }
                as u64;
        if tbl_phys == 0 {
            continue;
        }
        let Some(tbl_virt) = hhdm_offset.checked_add(tbl_phys) else {
            continue;
        };
        if unsafe { validate_sdt(tbl_virt, Some(sig)) }.is_some() {
            return Some(tbl_phys);
        }
    }
    None
}
