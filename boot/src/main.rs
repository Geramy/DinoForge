#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

mod elf;
#[cfg(target_arch = "aarch64")]
mod paging_aarch64;
#[cfg(any(target_arch = "riscv64", test))]
mod paging_riscv64;
#[cfg(target_arch = "x86_64")]
mod paging_x86_64;

use core::arch::asm;
use core::ffi::c_void;
#[cfg(not(test))]
use core::panic::PanicInfo;
use r_efi::efi::{self, Guid, Handle, MemoryDescriptor, Status};
use r_efi::protocols::device_path::{
    self as efi_dp, PROTOCOL_GUID as DEVICE_PATH_GUID, Protocol as DevicePathProtocol,
};
use r_efi::protocols::file::{self as efi_file, Protocol as FileProtocol};
use r_efi::protocols::graphics_output::{
    PIXEL_BLUE_GREEN_RED_RESERVED_8_BIT_PER_COLOR, PIXEL_RED_GREEN_BLUE_RESERVED_8_BIT_PER_COLOR,
    PROTOCOL_GUID as GOP_GUID, Protocol as GraphicsOutputProtocol,
};
use r_efi::protocols::loaded_image::{
    PROTOCOL_GUID as LOADED_IMAGE_GUID, Protocol as LoadedImageProtocol,
};
use r_efi::protocols::simple_file_system::{
    PROTOCOL_GUID as SFS_GUID, Protocol as SimpleFileSystemProtocol,
};
use runtime_abi::{
    AbiSlice, BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo, EarlyUartKind, FingerprintMode,
    FirmwareTableKind, FramebufferInfo, MemoryKind, MemoryRegion, PixelFormat,
};

#[cfg(target_arch = "x86_64")]
use paging_x86_64::{
    FramePool, HHDM_OFFSET, PTE_NO_EXECUTE, PTE_PWT, PTE_WRITABLE, PageTableBuilder,
};

#[cfg(target_arch = "aarch64")]
use paging_aarch64::{
    FramePool, HHDM_OFFSET, PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE, PageTableBuilder,
};

#[cfg(target_arch = "riscv64")]
use paging_riscv64::{
    FramePool, HHDM_OFFSET, PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE, PageTableBuilder,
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

/// UTF-16 `"REFORGE\0"` load-option sentinel passed to chainloaded REFORGE.EFI to avoid self-recursion.
static REFORGE_LOAD_OPTION: [u16; 8] = [
    b'R' as u16,
    b'E' as u16,
    b'F' as u16,
    b'O' as u16,
    b'R' as u16,
    b'G' as u16,
    b'E' as u16,
    0,
];

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    serial_str("[boot] PANIC!\n");
    loop {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags))
        };
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        unsafe {
            asm!("wfi", options(nomem, nostack))
        };
    }
}

#[cfg(target_arch = "x86_64")]
fn serial_init() {
    outb(0x3f9, 0x00);
    outb(0x3fb, 0x80);
    outb(0x3f8, 0x01);
    outb(0x3f9, 0x00);
    outb(0x3fb, 0x03);
    outb(0x3fa, 0xC7);
    outb(0x3fc, 0x0B);
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn serial_init() {}

#[cfg(target_arch = "x86_64")]
fn serial_byte(b: u8) {
    while (inb(0x3fd) & 0x20) == 0 {
        core::hint::spin_loop();
    }
    outb(0x3f8, b);
}

#[cfg(target_arch = "aarch64")]
fn serial_byte(b: u8) {
    const PL011_BASE: usize = 0x0900_0000;
    unsafe {
        while (core::ptr::read_volatile((PL011_BASE + 0x18) as *const u32) & (1 << 5)) != 0 {
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(PL011_BASE as *mut u32, b as u32);
    }
}

#[cfg(target_arch = "riscv64")]
fn serial_byte(b: u8) {
    const NS16550_BASE: usize = 0x1000_0000;
    unsafe {
        while (core::ptr::read_volatile((NS16550_BASE + 5) as *const u8) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(NS16550_BASE as *mut u8, b);
    }
}

fn serial_str(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            serial_byte(b'\r');
        }
        serial_byte(b);
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

fn alloc_pages(bs: &efi::BootServices, num_pages: usize) -> Result<u64, &'static str> {
    let mut addr: efi::PhysicalAddress = 0;
    let status = (bs.allocate_pages)(
        efi::ALLOCATE_ANY_PAGES,
        efi::LOADER_DATA,
        num_pages,
        &mut addr,
    );
    if status != Status::SUCCESS {
        return Err("UEFI AllocatePages failed");
    }
    unsafe {
        core::ptr::write_bytes(addr as *mut u8, 0, num_pages * 4096);
    }
    Ok(addr)
}

fn read_esp_file(
    image_handle: Handle,
    bs: &efi::BootServices,
    path_ascii: &[u8],
) -> Result<(u64, usize), &'static str> {
    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    let st = (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr);
    if st != Status::SUCCESS || li_ptr.is_null() {
        return Err("failed to open LoadedImageProtocol");
    }
    let loaded_image = unsafe { &*(li_ptr as *const LoadedImageProtocol) };

    let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
    let mut sfs_guid = SFS_GUID;
    let st = (bs.handle_protocol)(loaded_image.device_handle, &mut sfs_guid, &mut sfs_ptr);
    if st != Status::SUCCESS || sfs_ptr.is_null() {
        return Err("failed to open SimpleFileSystemProtocol");
    }
    let sfs = unsafe { &mut *(sfs_ptr as *mut SimpleFileSystemProtocol) };

    let mut root: *mut FileProtocol = core::ptr::null_mut();
    let st = (sfs.open_volume)(sfs, &mut root);
    if st != Status::SUCCESS || root.is_null() {
        return Err("failed to open ESP root volume");
    }

    let mut path_utf16: [u16; 64] = [0; 64];
    if path_ascii.len() >= path_utf16.len() {
        return Err("ESP file path too long");
    }
    for (i, &b) in path_ascii.iter().enumerate() {
        path_utf16[i] = b as u16;
    }

    let mut file: *mut FileProtocol = core::ptr::null_mut();
    let st = unsafe {
        ((*root).open)(
            root,
            &mut file,
            path_utf16.as_mut_ptr(),
            efi_file::MODE_READ,
            0,
        )
    };
    if st != Status::SUCCESS || file.is_null() {
        let _ = unsafe { ((*root).close)(root) };
        return Err("failed to open ESP file");
    }

    #[repr(align(8))]
    struct AlignedBuf([u8; 512]);
    let mut info_buf = AlignedBuf([0u8; 512]);
    let mut info_size = info_buf.0.len();
    let mut info_guid = efi_file::INFO_ID;
    let st = unsafe {
        ((*file).get_info)(
            file,
            &mut info_guid,
            &mut info_size,
            info_buf.0.as_mut_ptr() as *mut c_void,
        )
    };
    if st != Status::SUCCESS {
        let _ = unsafe { ((*file).close)(file) };
        let _ = unsafe { ((*root).close)(root) };
        return Err("failed to query ESP FileInfo");
    }
    let file_info = unsafe { &*(info_buf.0.as_ptr() as *const efi_file::Info<0>) };
    let file_size = file_info.file_size as usize;
    if file_size == 0 {
        let _ = unsafe { ((*file).close)(file) };
        let _ = unsafe { ((*root).close)(root) };
        return Err("ESP file is empty");
    }

    let num_pages = file_size.div_ceil(4096);
    let buf_phys = alloc_pages(bs, num_pages)?;
    let mut read_len = file_size;
    let st = unsafe { ((*file).read)(file, &mut read_len, buf_phys as *mut c_void) };
    let _ = unsafe { ((*file).close)(file) };
    let _ = unsafe { ((*root).close)(root) };
    if st != Status::SUCCESS || read_len != file_size {
        return Err("failed to read ESP file");
    }

    Ok((buf_phys, file_size))
}

/// Returns `true` if this image was already chainloaded via `REFORGE_LOAD_OPTION`, preventing
/// recursive loops when `REFORGE.EFI` is staged as a copy of the bootloader.
fn is_already_reforge_chainloaded(image_handle: Handle, bs: &efi::BootServices) -> bool {
    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    let st = (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr);
    if st != Status::SUCCESS || li_ptr.is_null() {
        return false;
    }
    let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
    let expected_bytes = core::mem::size_of_val(&REFORGE_LOAD_OPTION) as u32;
    if li.load_options.is_null() || li.load_options_size < expected_bytes {
        return false;
    }
    let opts = unsafe {
        core::slice::from_raw_parts(
            li.load_options as *const u16,
            REFORGE_LOAD_OPTION.len(),
        )
    };
    opts == REFORGE_LOAD_OPTION
}

/// Attempts UEFI `LoadImage` + `StartImage` on the recovery Reforge image
/// (`\EFI\BOOT\REFORGE.EFI`, `\EFI\DINOFORGE\REFORGE.EFI`, or `\EFI\REFORGE.EFI`).
/// Returns `true` if `StartImage` succeeded and recovery completed; `false` to fall back to kernel boot.
fn try_chainload_reforge(image_handle: Handle, bs: &efi::BootServices) -> bool {
    if is_already_reforge_chainloaded(image_handle, bs) {
        serial_str("[boot] Already running under REFORGE fallback; proceeding to kernel boot.\n");
        return false;
    }

    let candidates: [&[u8]; 3] = [
        b"\\EFI\\BOOT\\REFORGE.EFI",
        b"\\EFI\\DINOFORGE\\REFORGE.EFI",
        b"\\EFI\\REFORGE.EFI",
    ];

    for path in candidates {
        let Ok((img_phys, img_len)) = read_esp_file(image_handle, bs, path) else {
            continue;
        };

        let mut child_handle: Handle = core::ptr::null_mut();
        let st_load = (bs.load_image)(
            efi::Boolean::FALSE,
            image_handle,
            core::ptr::null_mut(),
            img_phys as *mut c_void,
            img_len,
            &mut child_handle,
        );
        if st_load != Status::SUCCESS || child_handle.is_null() {
            serial_str("[boot] WARN: UEFI LoadImage failed for REFORGE.EFI candidate\n");
            continue;
        }

        // Tag child's LoadedImageProtocol with REFORGE_LOAD_OPTION to guard against self-recursion
        let mut child_li_ptr: *mut c_void = core::ptr::null_mut();
        let mut li_guid = LOADED_IMAGE_GUID;
        if (bs.handle_protocol)(child_handle, &mut li_guid, &mut child_li_ptr) == Status::SUCCESS
            && !child_li_ptr.is_null()
        {
            let child_li = unsafe { &mut *(child_li_ptr as *mut LoadedImageProtocol) };
            child_li.load_options = REFORGE_LOAD_OPTION.as_ptr() as *mut c_void;
            child_li.load_options_size = core::mem::size_of_val(&REFORGE_LOAD_OPTION) as u32;
        }

        serial_str("[boot] Hardware mismatch: launching REFORGE.EFI via UEFI StartImage...\n");
        let mut exit_data_size: usize = 0;
        let mut exit_data: *mut efi::Char16 = core::ptr::null_mut();
        let st_start = (bs.start_image)(child_handle, &mut exit_data_size, &mut exit_data);
        if st_start == Status::SUCCESS {
            return true;
        }
        serial_str("[boot] WARN: REFORGE.EFI StartImage returned error; falling back to kernel\n");
    }

    false
}

/// Derives a deterministic 16-byte `boot_volume_guid` from the ESP device handle:
/// 1. Extracts the real GPT Partition GUID from the UEFI Hard Drive Media Device Path node if present.
/// 2. Otherwise deterministically hashes the device path nodes + ESP volume metadata (and handle
///    fallback) via BLAKE3 into an RFC 4122 deterministic GUID so it is never `[0; 16]`.
fn compute_boot_volume_guid(image_handle: Handle, bs: &efi::BootServices) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"dinoforge-boot-volume-guid-v1:");
    let mut fed_identity = false;

    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    if (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr) == Status::SUCCESS
        && !li_ptr.is_null()
    {
        let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
        let dev_handle = li.device_handle;

        // 1. Walk EFI_DEVICE_PATH_PROTOCOL looking for a GPT Hard Drive node (Type 4, SubType 1, SigType 2)
        let mut dp_ptr: *mut c_void = core::ptr::null_mut();
        let mut dp_guid = DEVICE_PATH_GUID;
        if (bs.handle_protocol)(dev_handle, &mut dp_guid, &mut dp_ptr) == Status::SUCCESS
            && !dp_ptr.is_null()
        {
            let mut cur = dp_ptr as *const u8;
            for _ in 0..64 {
                let hdr = unsafe { &*(cur as *const DevicePathProtocol) };
                let len = u16::from_le_bytes(hdr.length) as usize;
                if len < 4 || len > 1024 {
                    break;
                }
                let node_bytes = unsafe { core::slice::from_raw_parts(cur, len) };
                hasher.update(node_bytes);
                fed_identity = true;

                // Media Device Path (0x04), Hard Drive (0x01): bytes 24..40 = Partition Signature, byte 41 = SignatureType (2 = GUID)
                if hdr.r#type == efi_dp::TYPE_MEDIA
                    && hdr.sub_type == efi_dp::Media::SUBTYPE_HARDDRIVE
                    && len >= 42
                    && node_bytes[41] == 0x02
                {
                    let mut guid = [0u8; 16];
                    guid.copy_from_slice(&node_bytes[24..40]);
                    if guid != [0u8; 16] {
                        return guid;
                    }
                }

                if hdr.r#type == efi_dp::TYPE_END && hdr.sub_type == efi_dp::End::SUBTYPE_ENTIRE {
                    break;
                }
                cur = unsafe { cur.add(len) };
            }
        }

        // 2. Also incorporate ESP FileSystemInfo (volume size & volume label) when available
        let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
        let mut sfs_guid = SFS_GUID;
        if (bs.handle_protocol)(dev_handle, &mut sfs_guid, &mut sfs_ptr) == Status::SUCCESS
            && !sfs_ptr.is_null()
        {
            let sfs = unsafe { &mut *(sfs_ptr as *mut SimpleFileSystemProtocol) };
            let mut root: *mut FileProtocol = core::ptr::null_mut();
            if (sfs.open_volume)(sfs, &mut root) == Status::SUCCESS && !root.is_null() {
                #[repr(align(8))]
                struct FsInfoBuf([u8; 256]);
                let mut buf = FsInfoBuf([0u8; 256]);
                let mut sz = buf.0.len();
                let mut fs_info_guid = efi_file::SYSTEM_INFO_ID;
                let st = unsafe {
                    ((*root).get_info)(
                        root,
                        &mut fs_info_guid,
                        &mut sz,
                        buf.0.as_mut_ptr() as *mut c_void,
                    )
                };
                let _ = unsafe { ((*root).close)(root) };
                if st == Status::SUCCESS && sz > 0 && sz <= buf.0.len() {
                    hasher.update(&buf.0[..sz]);
                    fed_identity = true;
                }
            }
        }

        if !fed_identity {
            hasher.update(&(dev_handle as usize as u64).to_le_bytes());
        }
    } else {
        hasher.update(&(image_handle as usize as u64).to_le_bytes());
    }

    let digest = hasher.finalize();
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest.as_bytes()[..16]);
    // Set RFC 4122 deterministic v5 version & variant bits
    guid[6] = (guid[6] & 0x0F) | 0x50;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

fn query_gop(bs: &efi::BootServices) -> Option<FramebufferInfo> {
    let mut gop_ptr: *mut c_void = core::ptr::null_mut();
    let mut gop_guid = GOP_GUID;
    let st = (bs.locate_protocol)(&mut gop_guid, core::ptr::null_mut(), &mut gop_ptr);
    if st != Status::SUCCESS || gop_ptr.is_null() {
        return None;
    }
    let gop = unsafe { &*(gop_ptr as *const GraphicsOutputProtocol) };
    let mode = unsafe { &*gop.mode };
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        // UEFI PixelBltOnly GOP (e.g. AAVMF VirtioGpuDxe) — kernel will allocate a DMA scanout buffer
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
        virt_base: HHDM_OFFSET + mode.frame_buffer_base,
        size_bytes: mode.frame_buffer_size as u64,
        width: info.horizontal_resolution,
        height: info.vertical_resolution,
        stride_pixels: info.pixels_per_scan_line,
        pixel_format,
    })
}

fn find_firmware_table(st: &efi::SystemTable) -> (FirmwareTableKind, u64) {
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

fn compute_hw_fingerprint() -> [u8; 32] {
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

fn convert_mem_type(ty: u32) -> MemoryKind {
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
fn is_uefi_mmio_type(ty: u32) -> bool {
    matches!(
        ty,
        efi::MEMORY_MAPPED_IO | efi::MEMORY_MAPPED_IO_PORT_SPACE
    )
}

/// Derives whether a 2 MiB physical window `[chunk_start, chunk_start + 2 MiB)` should be mapped
/// with Device MMIO attributes directly from the UEFI `MemoryMap` descriptors instead of hardcoding
/// a platform-specific address threshold.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn classify_chunk_as_device(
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
    // Any region overlapping UEFI RAM is Normal WB; unlisted holes (e.g. GIC/PL011/PCIe MMIO) are Device
    !overlaps_ram
}

fn parse_manifest_fingerprint(toml_bytes: &[u8]) -> (FingerprintMode, Option<[u8; 32]>) {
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

fn boot_inner(image_handle: Handle, system_table: *mut efi::SystemTable) -> Result<(), &'static str> {
    serial_init();
    serial_str("[boot] DinoForgeOS Pure Rust UEFI bootloader starting...\n");

    let st = unsafe { &*system_table };
    let bs = unsafe { &*st.boot_services };

    let hw_fp = compute_hw_fingerprint();
    let boot_volume_guid = compute_boot_volume_guid(image_handle, bs);

    // Check hardware fingerprint against \EFI\DINOFORGE\MACHINE.TOML (hardware-swap safety)
    let (fp_mode, fp_matched) =
        match read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\MACHINE.TOML") {
            Ok((p, l)) => {
                let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, l) };
                let (mode, expected) = parse_manifest_fingerprint(bytes);
                let matched = match (mode, expected) {
                    (FingerprintMode::Off, _) | (_, None) => true,
                    (_, Some(exp)) => exp == hw_fp,
                };
                if !matched {
                    serial_str(
                        "[boot] WARN: hardware fingerprint mismatch — attempting REFORGE.EFI recovery...\n",
                    );
                    if try_chainload_reforge(image_handle, bs) {
                        return Ok(());
                    }
                    serial_str(
                        "[boot] WARN: REFORGE.EFI unavailable or declined — falling back to kernel boot\n",
                    );
                }
                (mode, matched)
            }
            Err(_) => (FingerprintMode::Off, true),
        };

    let (elf_phys, elf_len) = read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\KERNEL.ELF")?;
    let elf_bytes = unsafe { core::slice::from_raw_parts(elf_phys as *const u8, elf_len) };
    let parsed = elf::ParsedElf::parse(elf_bytes)?;
    serial_str("[boot] Loaded \\EFI\\DINOFORGE\\KERNEL.ELF\n");

    let (initrd_phys, initrd_len) =
        match read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\INIT.ELF") {
            Ok((p, l)) => {
                serial_str("[boot] Loaded \\EFI\\DINOFORGE\\INIT.ELF\n");
                (p, l as u64)
            }
            Err(_) => (0, 0),
        };

    let (binpack_phys, binpack_len) =
        match read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\BINFS.PACK") {
            Ok((p, l)) => {
                serial_str("[boot] Loaded \\EFI\\DINOFORGE\\BINFS.PACK\n");
                (p, l as u64)
            }
            Err(_) => (0, 0),
        };

    let fb = query_gop(bs);
    let (fw_kind, fw_phys) = find_firmware_table(st);

    let pt_pool_phys = alloc_pages(bs, 256)?;
    let mut pt = PageTableBuilder::new(FramePool::new(pt_pool_phys, 256))?;

    let mut kernel_first_phys = u64::MAX;
    let mut kernel_min_va = u64::MAX;
    let mut kernel_max_va = 0u64;

    for idx in 0..parsed.ehdr.e_phnum {
        let ph = parsed.phdr(idx);
        if ph.p_type != elf::PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let page_off = (ph.p_vaddr & 0xfff) as usize;
        let total_bytes = page_off + (ph.p_memsz as usize);
        let num_pages = total_bytes.div_ceil(4096);
        let seg_phys = alloc_pages(bs, num_pages)?;

        if kernel_first_phys == u64::MAX {
            kernel_first_phys = seg_phys;
        }
        let va_start = ph.p_vaddr & !0xfff;
        let va_end = (ph.p_vaddr + ph.p_memsz + 0xfff) & !0xfff;
        if va_start < kernel_min_va {
            kernel_min_va = va_start;
        }
        if va_end > kernel_max_va {
            kernel_max_va = va_end;
        }

        let src = parsed.segment_bytes(&ph)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                (seg_phys as *mut u8).add(page_off),
                src.len(),
            );
        }

        let mut flags = 0u64;
        if (ph.p_flags & elf::PF_W) != 0 {
            flags |= PTE_WRITABLE;
        }
        if (ph.p_flags & elf::PF_X) == 0 {
            flags |= PTE_NO_EXECUTE;
        }

        for p in 0..num_pages {
            let offset = (p as u64) * 4096;
            pt.map_4k(va_start + offset, seg_phys + offset, flags)?;
        }
    }

    if kernel_first_phys == u64::MAX {
        return Err("KERNEL.ELF contained no PT_LOAD segments");
    }

    let stack_pages = 16usize;
    let stack_phys = alloc_pages(bs, stack_pages)?;
    let stack_top_virt = HHDM_OFFSET + stack_phys + (stack_pages as u64) * 4096;

    let boot_info_phys = alloc_pages(bs, 1)?;
    let regions_pages = 8usize;
    let regions_phys = alloc_pages(bs, regions_pages)?;
    let max_regions = (regions_pages * 4096) / core::mem::size_of::<MemoryRegion>();

    let mmap_buf_pages = 8usize;
    let mmap_buf_phys = alloc_pages(bs, mmap_buf_pages)?;
    let mmap_buf_cap = mmap_buf_pages * 4096;

    let mut map_size = mmap_buf_cap;
    let mut map_key = 0usize;
    let mut desc_size = 0usize;
    let mut desc_ver = 0u32;
    let st_mm = (bs.get_memory_map)(
        &mut map_size,
        mmap_buf_phys as *mut MemoryDescriptor,
        &mut map_key,
        &mut desc_size,
        &mut desc_ver,
    );
    if st_mm != Status::SUCCESS || desc_size == 0 {
        return Err("initial GetMemoryMap failed");
    }

    let mut max_phys: u64 = 4u64 * 1024 * 1024 * 1024;
    let count = map_size / desc_size;
    for i in 0..count {
        let d = unsafe { &*((mmap_buf_phys + (i * desc_size) as u64) as *const MemoryDescriptor) };
        let end = d
            .physical_start
            .saturating_add(d.number_of_pages.saturating_mul(4096));
        if end > max_phys && end <= 64u64 * 1024 * 1024 * 1024 {
            max_phys = end;
        }
    }
    if let Some(ref fb_info) = fb {
        let fb_end = fb_info.phys_base.saturating_add(fb_info.size_bytes);
        if fb_end > max_phys {
            max_phys = fb_end;
        }
    }
    max_phys = (max_phys + 0x1f_ffff) & !0x1f_ffff;

    #[cfg(target_arch = "x86_64")]
    {
        let mut addr = 0u64;
        while addr < max_phys {
            pt.map_2m(addr, addr, PTE_WRITABLE)?;
            pt.map_2m(HHDM_OFFSET + addr, addr, PTE_WRITABLE | PTE_NO_EXECUTE)?;
            addr += 2 * 1024 * 1024;
        }
        if let Some(ref fb_info) = fb {
            let fb_start = fb_info.phys_base & !0x1f_ffff;
            let fb_end = (fb_info.phys_base + fb_info.size_bytes + 0x1f_ffff) & !0x1f_ffff;
            let mut p = fb_start;
            while p < fb_end {
                pt.map_2m(HHDM_OFFSET + p, p, PTE_WRITABLE | PTE_PWT | PTE_NO_EXECUTE)?;
                p += 2 * 1024 * 1024;
            }
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    {
        // Derive Device MMIO attributes directly from UEFI MemoryMap descriptors (EFI_MEMORY_MAPPED_IO
        // & non-RAM MMIO windows) rather than hardcoding a fixed `< 1 GiB` threshold.
        let mut addr = 0u64;
        while addr < max_phys {
            let is_dev = classify_chunk_as_device(addr, mmap_buf_phys, count, desc_size);
            let extra = if is_dev { PTE_DEVICE } else { 0 };
            pt.map_2m(addr, addr, PTE_WRITABLE | extra)?;
            pt.map_2m(
                HHDM_OFFSET + addr,
                addr,
                PTE_WRITABLE | PTE_NO_EXECUTE | extra,
            )?;
            addr += 2 * 1024 * 1024;
        }

        // Explicitly map any EFI_MEMORY_MAPPED_IO descriptors above max_phys into HHDM as Device MMIO
        for i in 0..count {
            let d =
                unsafe { &*((mmap_buf_phys + (i * desc_size) as u64) as *const MemoryDescriptor) };
            if d.number_of_pages == 0 || !is_uefi_mmio_type(d.r#type) {
                continue;
            }
            let mmio_start = d.physical_start & !0x1f_ffff;
            let mmio_end = d
                .physical_start
                .saturating_add(d.number_of_pages.saturating_mul(4096))
                .saturating_add(0x1f_ffff)
                & !0x1f_ffff;
            if mmio_end <= max_phys {
                continue;
            }
            let mut p = mmio_start.max(max_phys);
            while p < mmio_end {
                pt.map_2m(
                    HHDM_OFFSET + p,
                    p,
                    PTE_WRITABLE | PTE_NO_EXECUTE | PTE_DEVICE,
                )?;
                p += 2 * 1024 * 1024;
            }
        }

        if let Some(ref fb_info) = fb {
            let fb_start = fb_info.phys_base & !0x1f_ffff;
            let fb_end = (fb_info.phys_base + fb_info.size_bytes + 0x1f_ffff) & !0x1f_ffff;
            let mut p = fb_start;
            while p < fb_end {
                pt.map_2m(HHDM_OFFSET + p, p, PTE_WRITABLE | PTE_WC | PTE_NO_EXECUTE)?;
                p += 2 * 1024 * 1024;
            }
        }
    }

    serial_str("[boot] Page tables built (identity + HHDM + higher-half ELF). Exiting UEFI...\n");

    let mut exited = false;
    for _ in 0..4 {
        map_size = mmap_buf_cap;
        let st_mm = (bs.get_memory_map)(
            &mut map_size,
            mmap_buf_phys as *mut MemoryDescriptor,
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        );
        if st_mm != Status::SUCCESS {
            return Err("GetMemoryMap before ExitBootServices failed");
        }
        let st_exit = (bs.exit_boot_services)(image_handle, map_key);
        if st_exit == Status::SUCCESS {
            exited = true;
            break;
        }
    }
    if !exited {
        return Err("ExitBootServices failed");
    }

    let regions_out =
        unsafe { core::slice::from_raw_parts_mut(regions_phys as *mut MemoryRegion, max_regions) };
    let desc_count = (map_size / desc_size).min(max_regions);
    let mut written = 0usize;
    for i in 0..desc_count {
        let d = unsafe { &*((mmap_buf_phys + (i * desc_size) as u64) as *const MemoryDescriptor) };
        if d.number_of_pages == 0 {
            continue;
        }
        regions_out[written] = MemoryRegion {
            base: d.physical_start,
            len: d.number_of_pages * 4096,
            kind: convert_mem_type(d.r#type),
            _pad: 0,
        };
        written += 1;
    }

    #[cfg(target_arch = "x86_64")]
    let (uart_base, uart_kind) = (0x3f8u64, EarlyUartKind::Ns16550Pio);
    #[cfg(target_arch = "aarch64")]
    let (uart_base, uart_kind) = (0x0900_0000u64, EarlyUartKind::Pl011Mmio);
    #[cfg(target_arch = "riscv64")]
    let (uart_base, uart_kind) = (0x1000_0000u64, EarlyUartKind::Ns16550Mmio);

    let boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: hw_fp,
        fingerprint_mode: fp_mode,
        fingerprint_matched: fp_matched as u8,
        _pad0: [0; 3],
        page_size: 4096,
        hhdm_offset: HHDM_OFFSET,
        kernel_phys_base: kernel_first_phys,
        kernel_virt_base: kernel_min_va,
        kernel_size: kernel_max_va.saturating_sub(kernel_min_va),
        memory_map: AbiSlice::from_raw(HHDM_OFFSET + regions_phys, written as u64),
        firmware_table_kind: fw_kind,
        _pad1: 0,
        firmware_table_phys: fw_phys,
        has_framebuffer: if fb.is_some() { 1 } else { 0 },
        _pad2: [0; 7],
        framebuffer: fb.unwrap_or_else(FramebufferInfo::empty),
        boot_volume_guid,
        initrd_phys_base: initrd_phys,
        initrd_size: initrd_len,
        binpack_phys_base: binpack_phys,
        binpack_size: binpack_len,
        early_uart_base: uart_base,
        early_uart_kind: uart_kind,
        _pad3: 0,
    };
    unsafe {
        core::ptr::write(boot_info_phys as *mut BootInfo, boot_info);
    }

    serial_str("[boot] Jumping into higher-half kernel _start...\n");

    #[cfg(target_arch = "x86_64")]
    unsafe {
        paging_x86_64::jump_to_kernel(
            pt.pml4_phys,
            stack_top_virt,
            HHDM_OFFSET + boot_info_phys,
            parsed.ehdr.e_entry,
        );
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        paging_aarch64::jump_to_kernel(
            pt.ttbr0_phys,
            pt.ttbr1_phys,
            stack_top_virt,
            HHDM_OFFSET + boot_info_phys,
            parsed.ehdr.e_entry,
        );
    }

    #[cfg(target_arch = "riscv64")]
    unsafe {
        paging_riscv64::jump_to_kernel(
            pt.root_phys,
            stack_top_virt,
            HHDM_OFFSET + boot_info_phys,
            parsed.ehdr.e_entry,
        );
    }
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(
    image_handle: Handle,
    system_table: *mut efi::SystemTable,
) -> Status {
    match boot_inner(image_handle, system_table) {
        Ok(()) => Status::SUCCESS,
        Err(msg) => {
            serial_str("[boot] FATAL: ");
            serial_str(msg);
            serial_str("\n");
            Status::LOAD_ERROR
        }
    }
}
