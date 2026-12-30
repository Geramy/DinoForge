#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

extern crate alloc;

mod efi_console;
mod efi_fs;
mod efi_hw;
mod efi_paging;
#[cfg(target_arch = "aarch64")]
mod paging_aarch64;
#[cfg(target_arch = "riscv64")]
use dinoforge_boot::paging_riscv64;
#[cfg(target_arch = "x86_64")]
mod paging_x86_64;

use dinoforge_boot::{dram_opp, elf, kernel_sig};
use efi_console::{serial_init, serial_str};
use efi_fs::{alloc_pages, compute_boot_volume_guid, read_esp_file, try_chainload_reforge};
use efi_hw::{
    compute_hw_fingerprint, find_firmware_table, find_smbios_max_memory_mts,
    parse_manifest_fingerprint, probe_cpu_vendor_bytes, query_gop,
};
use efi_paging::{
    copy_exit_regions, map_hhdm_and_framebuffer, map_kernel_segments, stage_boot_handoffs,
};
use r_efi::efi::{self, Handle, MemoryDescriptor, Status};
use runtime_abi::{
    AbiSlice, BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo, EarlyUartKind, FingerprintMode,
    FramebufferInfo, MemoryRegion,
};

#[cfg(target_os = "uefi")]
mod boot_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const HEAP_BYTES: usize = 1024 * 1024;

    #[repr(align(16))]
    struct HeapArena(UnsafeCell<[u8; HEAP_BYTES]>);
    unsafe impl Sync for HeapArena {}

    static ARENA: HeapArena = HeapArena(UnsafeCell::new([0u8; HEAP_BYTES]));
    static OFFSET: AtomicUsize = AtomicUsize::new(0);

    pub struct BootBumpAllocator;

    unsafe impl GlobalAlloc for BootBumpAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let align = layout.align().max(16);
            let size = layout.size();
            let mut cur = OFFSET.load(Ordering::Relaxed);
            loop {
                let aligned = (cur + align - 1) & !(align - 1);
                let Some(next) = aligned.checked_add(size) else {
                    return core::ptr::null_mut();
                };
                if next > HEAP_BYTES {
                    return core::ptr::null_mut();
                }
                match OFFSET.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return unsafe { (ARENA.0.get() as *mut u8).add(aligned) },
                    Err(actual) => cur = actual,
                }
            }
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static GLOBAL: BootBumpAllocator = BootBumpAllocator;
}

#[cfg(target_arch = "x86_64")]
use paging_x86_64::{FramePool, HHDM_OFFSET, PageTableBuilder};
#[cfg(target_arch = "aarch64")]
use paging_aarch64::{FramePool, HHDM_OFFSET, PageTableBuilder};
#[cfg(target_arch = "riscv64")]
use paging_riscv64::{FramePool, HHDM_OFFSET, PageTableBuilder};

#[cfg(target_os = "uefi")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    serial_str("[boot] PANIC!\n");
    loop {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags))
        };
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack))
        };
    }
}

fn boot_inner(image_handle: Handle, system_table: *mut efi::SystemTable) -> Result<(), &'static str> {
    serial_init();
    serial_str("[boot] DinoForgeOS Pure Rust UEFI bootloader starting...\n");

    let st = unsafe { &*system_table };
    let bs = unsafe { &*st.boot_services };
    let hw_fp = compute_hw_fingerprint();
    let boot_volume_guid = compute_boot_volume_guid(image_handle, bs);

    let machine_toml_bytes: Option<&[u8]> =
        read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\MACHINE.TOML")
            .ok()
            .map(|(p, l)| unsafe { core::slice::from_raw_parts(p as *const u8, l) });
    let (fp_mode, fp_matched) = match machine_toml_bytes {
        Some(bytes) => {
            let (mode, expected) = parse_manifest_fingerprint(bytes);
            let matched = match (mode, expected) {
                (FingerprintMode::Off, _) | (_, None) => true,
                (_, Some(exp)) => exp == hw_fp,
            };
            if !matched {
                serial_str("[boot] WARN: hardware fingerprint mismatch — attempting REFORGE.EFI recovery...\n");
                if try_chainload_reforge(image_handle, bs) {
                    return Ok(());
                }
                serial_str("[boot] WARN: REFORGE.EFI unavailable or declined — falling back to kernel boot\n");
            }
            (mode, matched)
        }
        None => (FingerprintMode::Off, true),
    };

    let policy_bytes: Option<&[u8]> =
        read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\BOOT.POLICY")
            .ok()
            .map(|(p, l)| unsafe { core::slice::from_raw_parts(p as *const u8, l) });
    let verify_policy = kernel_sig::parse_boot_policy(policy_bytes, machine_toml_bytes);

    let (elf_phys, elf_len) = read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\KERNEL.ELF")?;
    let raw_elf_bytes = unsafe { core::slice::from_raw_parts(elf_phys as *const u8, elf_len) };
    let detached_sig_bytes: Option<&[u8]> =
        read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\KERNEL.SIG")
            .ok()
            .map(|(p, l)| unsafe { core::slice::from_raw_parts(p as *const u8, l) });

    let (elf_bytes, verify_outcome) =
        kernel_sig::verify_kernel_image_early(raw_elf_bytes, detached_sig_bytes, verify_policy)
            .map_err(|_| {
                serial_str("[boot/pki] REJECTED \\EFI\\DINOFORGE\\KERNEL.ELF: Tier-0 verified boot failure\n");
                "Tier-0 verified boot rejected kernel image"
            })?;
    match verify_outcome.status {
        kernel_sig::BootVerifyStatus::Verified => {
            serial_str("[boot/pki] Verified Tier-0 kernel signature -> status=Verified\n");
        }
        kernel_sig::BootVerifyStatus::UnlockedDev => {
            serial_str("[boot/pki] UnlockedDev mode: unsigned kernel -> status=UnlockedDev (UNVERIFIED)\n");
        }
    }

    let parsed = elf::ParsedElf::parse(elf_bytes)?;
    serial_str("[boot] Loaded \\EFI\\DINOFORGE\\KERNEL.ELF\n");

    let (initrd_phys, initrd_len) = match read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\INIT.ELF") {
        Ok((p, l)) => {
            serial_str("[boot] Loaded \\EFI\\DINOFORGE\\INIT.ELF\n");
            (p, l as u64)
        }
        Err(_) => (0, 0),
    };
    let (binpack_phys, binpack_len) = match read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\BINFS.PACK") {
        Ok((p, l)) => {
            serial_str("[boot] Loaded \\EFI\\DINOFORGE\\BINFS.PACK\n");
            (p, l as u64)
        }
        Err(_) => (0, 0),
    };

    let fb = query_gop(bs, HHDM_OFFSET);
    let (fw_kind, fw_phys) = find_firmware_table(st);
    let pt_pool_phys = alloc_pages(bs, 256)?;
    let mut pt = PageTableBuilder::new(FramePool::new(pt_pool_phys, 256))?;
    let klayout = map_kernel_segments(bs, &mut pt, &parsed)?;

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

    let (mut map_size, mut map_key, mut desc_size, mut desc_ver) = (mmap_buf_cap, 0usize, 0usize, 0u32);
    if (bs.get_memory_map)(
        &mut map_size,
        mmap_buf_phys as *mut MemoryDescriptor,
        &mut map_key,
        &mut desc_size,
        &mut desc_ver,
    ) != Status::SUCCESS
        || desc_size == 0
    {
        return Err("initial GetMemoryMap failed");
    }

    let mut max_phys: u64 = 4u64 * 1024 * 1024 * 1024;
    let mut usable_ram_bytes: u64 = 0;
    let count = map_size / desc_size;
    for i in 0..count {
        let d = unsafe { &*((mmap_buf_phys + (i * desc_size) as u64) as *const MemoryDescriptor) };
        let region_bytes = d.number_of_pages.saturating_mul(4096);
        if matches!(
            d.r#type,
            efi::CONVENTIONAL_MEMORY
                | efi::LOADER_CODE
                | efi::LOADER_DATA
                | efi::BOOT_SERVICES_CODE
                | efi::BOOT_SERVICES_DATA
        ) {
            usable_ram_bytes = usable_ram_bytes.saturating_add(region_bytes);
        }
        let end = d.physical_start.saturating_add(region_bytes);
        if end > max_phys && end <= 64u64 * 1024 * 1024 * 1024 {
            max_phys = end;
        }
    }
    if let Some(ref fb_info) = fb {
        max_phys = max_phys.max(fb_info.phys_base.saturating_add(fb_info.size_bytes));
    }
    max_phys = (max_phys + 0x1f_ffff) & !0x1f_ffff;

    let dram_opp_phys = alloc_pages(bs, runtime_abi::DRAM_OPP_HANDOFF_PAGES)?;
    let cpu_vendor = probe_cpu_vendor_bytes();
    let smbios_mts = find_smbios_max_memory_mts(st);
    let dram_platform = dram_opp::classify_uefi_dram_platform(&cpu_vendor, machine_toml_bytes);
    let ram_size_mb = (usable_ram_bytes / (1024 * 1024)).min(u32::MAX as u64) as u32;
    let dram_table = dram_opp::build_uefi_dram_opp_table(dram_platform, ram_size_mb, smbios_mts);
    unsafe {
        runtime_abi::write_raw_dram_opp_table(dram_opp_phys as *mut u8, &dram_table);
    }

    stage_boot_handoffs(
        image_handle,
        bs,
        &mut pt,
        usable_ram_bytes,
        &verify_outcome,
        dram_opp_phys,
    )?;
    serial_str("[boot] Staged UEFI DramOppTable (DFEMC001, mapped R--)\n");
    map_hhdm_and_framebuffer(&mut pt, max_phys, fb.as_ref(), mmap_buf_phys, count, desc_size)?;

    serial_str("[boot] Page tables built (identity + HHDM + higher-half ELF). Exiting UEFI...\n");
    let mut exited = false;
    for _ in 0..4 {
        map_size = mmap_buf_cap;
        if (bs.get_memory_map)(
            &mut map_size,
            mmap_buf_phys as *mut MemoryDescriptor,
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        ) != Status::SUCCESS
        {
            return Err("GetMemoryMap before ExitBootServices failed");
        }
        if (bs.exit_boot_services)(image_handle, map_key) == Status::SUCCESS {
            exited = true;
            break;
        }
    }
    if !exited {
        return Err("ExitBootServices failed");
    }

    let written = copy_exit_regions(mmap_buf_phys, map_size, desc_size, regions_phys, max_regions);
    #[cfg(target_arch = "x86_64")]
    let (uart_base, uart_kind) = (0x3f8u64, EarlyUartKind::Ns16550Pio);
    #[cfg(target_arch = "aarch64")]
    let (uart_base, uart_kind) = (0x0900_0000u64, EarlyUartKind::Pl011Mmio);
    #[cfg(target_arch = "riscv64")]
    let (uart_base, uart_kind) = (0x1000_0000u64, EarlyUartKind::Ns16550Mmio);

    let mut boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: hw_fp,
        fingerprint_mode: fp_mode,
        fingerprint_matched: fp_matched as u8,
        _pad0: [
            verify_outcome.status as u8,
            u8::from(verify_outcome.signature_present),
            verify_outcome.policy as u8,
        ],
        page_size: 4096,
        hhdm_offset: HHDM_OFFSET,
        kernel_phys_base: klayout.first_phys,
        kernel_virt_base: klayout.min_va,
        kernel_size: klayout.max_va.saturating_sub(klayout.min_va),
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
    boot_info.set_boot_log_handoff();
    boot_info.set_dram_opp_handoff();
    unsafe {
        core::ptr::write(boot_info_phys as *mut BootInfo, boot_info);
    }

    serial_str("[boot] Jumping into higher-half kernel _start...\n");
    #[cfg(target_arch = "x86_64")]
    unsafe {
        paging_x86_64::jump_to_kernel(pt.pml4_phys, stack_top_virt, HHDM_OFFSET + boot_info_phys, parsed.ehdr.e_entry);
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        paging_aarch64::jump_to_kernel(pt.ttbr0_phys, pt.ttbr1_phys, stack_top_virt, HHDM_OFFSET + boot_info_phys, parsed.ehdr.e_entry);
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        paging_riscv64::jump_to_kernel(pt.root_phys, stack_top_virt, HHDM_OFFSET + boot_info_phys, parsed.ehdr.e_entry);
    }
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: Handle, system_table: *mut efi::SystemTable) -> Status {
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

#[cfg(not(target_os = "uefi"))]
#[allow(dead_code)]
fn main() {}
