use core::arch::asm;
use core::ffi::c_void;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use r_efi::efi::MemoryDescriptor;
use r_efi::efi::{self, Guid, Status};
use r_efi::protocols::graphics_output::{
    PIXEL_BLUE_GREEN_RED_RESERVED_8_BIT_PER_COLOR, PIXEL_RED_GREEN_BLUE_RESERVED_8_BIT_PER_COLOR,
    PROTOCOL_GUID as GOP_GUID, Protocol as GraphicsOutputProtocol,
};
use runtime_abi::{
    FingerprintMode, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat,
};

const ACPI_20_TABLE_GUID: Guid = Guid::from_fields(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    0xbc,
    0x22,
    &[0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);

const ACPI_10_TABLE_GUID: Guid = Guid::from_fields(
    0xeb9d_2d30,
    0x2d88,
    0x11d3,
    0x9a,
    0x16,
    &[0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

const FDT_TABLE_GUID: Guid = Guid::from_fields(
    0xb1b6_21d5,
    0xf19c,
    0x41a5,
    0x83,
    0x0b,
    &[0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0],
);

const SMBIOS3_TABLE_GUID: Guid = Guid::from_fields(
    0xf2fd_1544,
    0x9794,
    0x4a2c,
    0x99,
    0x2e,
    &[0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94],
);

const SMBIOS_TABLE_GUID: Guid = Guid::from_fields(
    0xeb9d_2d31,
    0x2d88,
    0x11d3,
    0x9a,
    0x16,
    &[0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

pub(crate) fn query_gop(bs: &efi::BootServices, hhdm_offset: u64) -> Option<FramebufferInfo> {
    let mut gop_ptr: *mut c_void = core::ptr::null_mut();
    let mut gop_guid = GOP_GUID;
    let st = (bs.locate_protocol)(&mut gop_guid, core::ptr::null_mut(), &mut gop_ptr);
    if st != Status::SUCCESS || gop_ptr.is_null() {
        return None;
    }
    let gop = unsafe { &*(gop_ptr as *const GraphicsOutputProtocol) };
    let mode = unsafe { &*gop.mode };
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        return None;
    }
    let info = unsafe { &*mode.info };
    let pixel_format = match info.pixel_format {
        PIXEL_RED_GREEN_BLUE_RESERVED_8_BIT_PER_COLOR => PixelFormat::Rgb888,
        PIXEL_BLUE_GREEN_RED_RESERVED_8_BIT_PER_COLOR => PixelFormat::Bgr888,
        _ => PixelFormat::Bitmask,
    };
    Some(FramebufferInfo {
        phys_base: mode.frame_buffer_base,
        virt_base: hhdm_offset + mode.frame_buffer_base,
        size_bytes: mode.frame_buffer_size as u64,
        width: info.horizontal_resolution,
        height: info.vertical_resolution,
        stride_pixels: info.pixels_per_scan_line,
        pixel_format,
    })
}

pub(crate) fn find_firmware_table(st: &efi::SystemTable) -> (FirmwareTableKind, u64) {
    let entries = unsafe {
        core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries)
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    for e in entries {
        if e.vendor_guid == FDT_TABLE_GUID {
            return (FirmwareTableKind::DeviceTree, e.vendor_table as u64);
        }
    }
    for e in entries {
        if e.vendor_guid == ACPI_20_TABLE_GUID {
            return (FirmwareTableKind::AcpiRsdpV2, e.vendor_table as u64);
        }
    }
    for e in entries {
        if e.vendor_guid == ACPI_10_TABLE_GUID {
            return (FirmwareTableKind::AcpiRsdpV1, e.vendor_table as u64);
        }
    }
    for e in entries {
        if e.vendor_guid == FDT_TABLE_GUID {
            return (FirmwareTableKind::DeviceTree, e.vendor_table as u64);
        }
    }
    (FirmwareTableKind::None, 0)
}

pub(crate) fn probe_cpu_vendor_bytes() -> [u8; 12] {
    #[cfg(target_arch = "x86_64")]
    {
        let (ebx0, ecx0, edx0): (u32, u32, u32);
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "mov {b:e}, ebx",
                "pop rbx",
                inout("eax") 0u32 => _,
                b = out(reg) ebx0,
                out("ecx") ecx0,
                out("edx") edx0,
                options(nomem, preserves_flags)
            );
        }
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&ebx0.to_le_bytes());
        out[4..8].copy_from_slice(&edx0.to_le_bytes());
        out[8..12].copy_from_slice(&ecx0.to_le_bytes());
        out
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        [0u8; 12]
    }
}

pub(crate) fn find_smbios_max_memory_mts(st: &efi::SystemTable) -> Option<u32> {
    let entries = unsafe {
        core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries)
    };
    for e in entries {
        if e.vendor_guid == SMBIOS3_TABLE_GUID && !e.vendor_table.is_null() {
            let hdr = unsafe { core::slice::from_raw_parts(e.vendor_table as *const u8, 24) };
            if &hdr[0..5] == b"_SM3_" {
                let max_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
                let addr = u64::from_le_bytes([
                    hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
                ]);
                if addr != 0 && (4..=0x10_0000).contains(&max_len) {
                    let s = unsafe { core::slice::from_raw_parts(addr as *const u8, max_len) };
                    return dinoforge_boot::dram_opp::parse_smbios_max_memory_mts(s);
                }
            }
        }
    }
    for e in entries {
        if e.vendor_guid == SMBIOS_TABLE_GUID && !e.vendor_table.is_null() {
            let hdr = unsafe { core::slice::from_raw_parts(e.vendor_table as *const u8, 31) };
            if &hdr[0..4] == b"_SM_" {
                let len = u16::from_le_bytes([hdr[22], hdr[23]]) as usize;
                let addr = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as u64;
                if addr != 0 && (4..=0x10_0000).contains(&len) {
                    let s = unsafe { core::slice::from_raw_parts(addr as *const u8, len) };
                    return dinoforge_boot::dram_opp::parse_smbios_max_memory_mts(s);
                }
            }
        }
    }
    None
}

pub(crate) fn compute_hw_fingerprint() -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();

    #[cfg(target_arch = "x86_64")]
    {
        hasher.update(b"dinoforge-hw-v1:x86_64:");
        let (ebx0, ecx0, edx0): (u32, u32, u32);
        let eax1: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "mov {b:e}, ebx",
                "pop rbx",
                inout("eax") 0u32 => _,
                b = out(reg) ebx0,
                out("ecx") ecx0,
                out("edx") edx0,
                options(nomem, preserves_flags)
            );
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 1u32 => eax1,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        hasher.update(&ebx0.to_le_bytes());
        hasher.update(&edx0.to_le_bytes());
        hasher.update(&ecx0.to_le_bytes());
        hasher.update(&eax1.to_le_bytes());
    }

    #[cfg(target_arch = "aarch64")]
    {
        hasher.update(b"dinoforge-hw-v1:aarch64:");
        let midr: u64;
        unsafe { asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
        hasher.update(&midr.to_le_bytes());
    }

    #[cfg(target_arch = "riscv64")]
    {
        hasher.update(b"dinoforge-hw-v1:riscv64:");
        let satp: u64;
        unsafe { asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack)) };
        hasher.update(&satp.to_le_bytes());
    }

    *hasher.finalize().as_bytes()
}

pub(crate) fn convert_mem_type(ty: u32) -> MemoryKind {
    match ty {
        efi::CONVENTIONAL_MEMORY => MemoryKind::Usable,
        efi::LOADER_CODE | efi::LOADER_DATA => MemoryKind::KernelAndModules,
        efi::BOOT_SERVICES_CODE | efi::BOOT_SERVICES_DATA => MemoryKind::BootloaderReclaimable,
        efi::ACPI_RECLAIM_MEMORY => MemoryKind::AcpiReclaimable,
        efi::ACPI_MEMORY_NVS => MemoryKind::AcpiNvs,
        efi::MEMORY_MAPPED_IO | efi::MEMORY_MAPPED_IO_PORT_SPACE => MemoryKind::Mmio,
        _ => MemoryKind::Reserved,
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn is_uefi_ram_type(ty: u32) -> bool {
    matches!(
        ty,
        efi::CONVENTIONAL_MEMORY
            | efi::LOADER_CODE
            | efi::LOADER_DATA
            | efi::BOOT_SERVICES_CODE
            | efi::BOOT_SERVICES_DATA
            | efi::RUNTIME_SERVICES_CODE
            | efi::RUNTIME_SERVICES_DATA
            | efi::ACPI_RECLAIM_MEMORY
            | efi::ACPI_MEMORY_NVS
            | efi::PERSISTENT_MEMORY
    )
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) fn is_uefi_mmio_type(ty: u32) -> bool {
    matches!(
        ty,
        efi::MEMORY_MAPPED_IO | efi::MEMORY_MAPPED_IO_PORT_SPACE
    )
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) fn classify_chunk_as_device(
    chunk_start: u64,
    mmap_buf_phys: u64,
    count: usize,
    desc_size: usize,
) -> bool {
    let chunk_end = chunk_start.saturating_add(2 * 1024 * 1024);
    let mut overlaps_mmio = false;
    let mut overlaps_ram = false;

    for i in 0..count {
        let d = unsafe { &*((mmap_buf_phys + (i * desc_size) as u64) as *const MemoryDescriptor) };
        if d.number_of_pages == 0 {
            continue;
        }
        let d_start = d.physical_start;
        let d_end = d_start.saturating_add(d.number_of_pages.saturating_mul(4096));
        if d_end <= chunk_start || d_start >= chunk_end {
            continue;
        }
        if is_uefi_mmio_type(d.r#type) {
            overlaps_mmio = true;
            break;
        }
        if is_uefi_ram_type(d.r#type) {
            overlaps_ram = true;
        }
    }

    if overlaps_mmio {
        return true;
    }
    !overlaps_ram
}

pub(crate) fn parse_manifest_fingerprint(toml_bytes: &[u8]) -> (FingerprintMode, Option<[u8; 32]>) {
    let Ok(text) = core::str::from_utf8(toml_bytes) else {
        return (FingerprintMode::Off, None);
    };
    let mut mode = FingerprintMode::Off;
    let mut expected: Option<[u8; 32]> = None;

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("fingerprint_mode") {
            if rest.contains("\"relaxed\"") {
                mode = FingerprintMode::Relaxed;
            } else if rest.contains("\"strict\"") {
                mode = FingerprintMode::Strict;
            } else {
                mode = FingerprintMode::Off;
            }
        } else if let Some(rest) = t.strip_prefix("fingerprint_blake3")
            && let Some(q1) = rest.find('"')
            && let Some(q2) = rest[q1 + 1..].find('"')
        {
            let hex = &rest[q1 + 1..q1 + 1 + q2];
            if hex.len() == 64 {
                let mut out = [0u8; 32];
                let mut ok = true;
                for i in 0..32 {
                    let hi = hex_nib(hex.as_bytes()[i * 2]);
                    let lo = hex_nib(hex.as_bytes()[i * 2 + 1]);
                    match (hi, lo) {
                        (Some(h), Some(l)) => out[i] = (h << 4) | l,
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    expected = Some(out);
                }
            }
        }
    }
    (mode, expected)
}

fn hex_nib(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
