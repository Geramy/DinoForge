use dinoforge_boot::{elf, kernel_sig, sysconfig_boot};
use r_efi::efi::{self, Handle, MemoryDescriptor};
use runtime_abi::{FramebufferInfo, MemoryRegion};

use crate::efi_console::serial_str;
use crate::efi_fs::{alloc_pages, read_esp_file, write_esp_file_best_effort};
use crate::efi_hw::convert_mem_type;

#[cfg(target_arch = "x86_64")]
use crate::paging_x86_64::{HHDM_OFFSET, PTE_NO_EXECUTE, PTE_PWT, PTE_WRITABLE, PageTableBuilder};

#[cfg(target_arch = "aarch64")]
use crate::paging_aarch64::{
    HHDM_OFFSET, PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE, PageTableBuilder,
};

#[cfg(target_arch = "riscv64")]
use crate::paging_riscv64::{
    HHDM_OFFSET, PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE, PageTableBuilder,
};

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::efi_hw::{classify_chunk_as_device, is_uefi_mmio_type};

pub(crate) struct KernelLoadLayout {
    pub(crate) first_phys: u64,
    pub(crate) min_va: u64,
    pub(crate) max_va: u64,
}

pub(crate) fn map_kernel_segments(
    bs: &efi::BootServices,
    pt: &mut PageTableBuilder,
    parsed: &elf::ParsedElf<'_>,
) -> Result<KernelLoadLayout, &'static str> {
    let mut first_phys = u64::MAX;
    let mut min_va = u64::MAX;
    let mut max_va = 0u64;

    for idx in 0..parsed.ehdr.e_phnum {
        let ph = parsed.phdr(idx);
        if ph.p_type != elf::PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let page_off = (ph.p_vaddr & 0xfff) as usize;
        let num_pages = (page_off + (ph.p_memsz as usize)).div_ceil(4096);
        let seg_phys = alloc_pages(bs, num_pages)?;

        if first_phys == u64::MAX {
            first_phys = seg_phys;
        }
        let va_start = ph.p_vaddr & !0xfff;
        let va_end = (ph.p_vaddr + ph.p_memsz + 0xfff) & !0xfff;
        if va_start < min_va {
            min_va = va_start;
        }
        if va_end > max_va {
            max_va = va_end;
        }

        let src = parsed.segment_bytes(&ph)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                (seg_phys as *mut u8).add(page_off),
                src.len(),
            );
        }
        #[cfg(target_arch = "aarch64")]
        crate::paging_aarch64::clean_dcache_pou_range(seg_phys, num_pages * 4096);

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

    if first_phys == u64::MAX {
        return Err("KERNEL.ELF contained no PT_LOAD segments");
    }
    Ok(KernelLoadLayout { first_phys, min_va, max_va })
}

pub(crate) fn stage_boot_handoffs(
    image_handle: Handle,
    bs: &efi::BootServices,
    pt: &mut PageTableBuilder,
    usable_ram_bytes: u64,
    verify_outcome: &kernel_sig::BootVerifyOutcome,
    dram_opp_phys: u64,
) -> Result<(), &'static str> {
    let primary_sys_opt = read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\SYSCONFIG.BIN").ok();
    let lkg_sys_opt = read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\SYSCONFIG.LKG").ok();
    let root_vk = read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\SYSCONFIG.PUB")
        .ok()
        .and_then(|(p, l)| {
            let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, l) };
            sysconfig_boot::parse_root_verifying_key(bytes)
        });
    let dirty_boot_count = read_esp_file(image_handle, bs, b"\\EFI\\DINOFORGE\\BOOT.STATE")
        .ok()
        .map(|(p, l)| {
            let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, l) };
            sysconfig_boot::parse_dirty_boot_count(bytes)
        })
        .unwrap_or(0);

    if primary_sys_opt.is_some() || lkg_sys_opt.is_some() {
        let primary_slice = primary_sys_opt
            .map(|(p, l)| unsafe { core::slice::from_raw_parts(p as *const u8, l) });
        let lkg_slice =
            lkg_sys_opt.map(|(p, l)| unsafe { core::slice::from_raw_parts(p as *const u8, l) });
        let release_mode = verify_outcome.policy == kernel_sig::BootVerifyPolicy::Enforcing;
        let sel = sysconfig_boot::select_boot_sysconfig(
            primary_slice,
            lkg_slice,
            root_vk.as_ref(),
            usable_ram_bytes,
            dirty_boot_count,
            release_mode,
        )?;
        let next_dirty = dirty_boot_count.saturating_add(1);
        let state_bytes = sysconfig_boot::encode_dirty_boot_state(next_dirty);
        let _ = write_esp_file_best_effort(
            image_handle,
            bs,
            b"\\EFI\\DINOFORGE\\BOOT.STATE",
            &state_bytes,
        );

        let handoff_phys = alloc_pages(bs, 1)?;
        let handoff = sysconfig_boot::SysConfigBootHandoff {
            magic: sysconfig_boot::SYSCONFIG_HANDOFF_MAGIC,
            usable_ram_bytes,
            fallback_used: u8::from(sel.fallback_used),
            dirty_boot_count,
            signed_verified: u8::from(sel.signed_verified),
            _pad: [0; 5],
            _reserved: [0; 40],
            blob: sel.blob,
        };
        unsafe {
            core::ptr::write(handoff_phys as *mut sysconfig_boot::SysConfigBootHandoff, handoff);
        }
        pt.map_4k(0xFFFF_D000_0000_0000, handoff_phys, PTE_NO_EXECUTE)?;
        if sel.fallback_used {
            serial_str("[boot] WARN: primary SYSCONFIG.BIN rejected or dirty-boot watchdog tripped -> A/B fallback to SYSCONFIG.LKG\n");
        } else {
            serial_str("[boot] Verified primary \\EFI\\DINOFORGE\\SYSCONFIG.BIN (mapped R--)\n");
        }
    }

    let verify_handoff_phys = alloc_pages(bs, 1)?;
    let verify_handoff = kernel_sig::BootVerifyHandoff::from_outcome(verify_outcome);
    unsafe {
        core::ptr::write(
            verify_handoff_phys as *mut kernel_sig::BootVerifyHandoff,
            verify_handoff,
        );
    }
    pt.map_4k(
        kernel_sig::BOOT_VERIFY_HANDOFF_VADDR,
        verify_handoff_phys,
        PTE_NO_EXECUTE,
    )?;

    let boot_log_phys = alloc_pages(bs, runtime_abi::BOOT_LOG_HANDOFF_PAGES)?;
    crate::efi_console::attach_boot_log_handoff(boot_log_phys);
    for i in 0..runtime_abi::BOOT_LOG_HANDOFF_PAGES {
        let off = (i as u64) * 4096;
        pt.map_4k(
            runtime_abi::BOOT_LOG_HANDOFF_VADDR + off,
            boot_log_phys + off,
            PTE_NO_EXECUTE,
        )?;
    }
    for i in 0..runtime_abi::DRAM_OPP_HANDOFF_PAGES {
        let off = (i as u64) * 4096;
        pt.map_4k(
            runtime_abi::DRAM_OPP_HANDOFF_VADDR + off,
            dram_opp_phys + off,
            PTE_NO_EXECUTE,
        )?;
    }
    Ok(())
}

#[allow(unused_variables)]
pub(crate) fn map_hhdm_and_framebuffer(
    pt: &mut PageTableBuilder,
    max_phys: u64,
    fb: Option<&FramebufferInfo>,
    mmap_buf_phys: u64,
    count: usize,
    desc_size: usize,
) -> Result<(), &'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        let mut addr = 0u64;
        while addr < max_phys {
            pt.map_2m(addr, addr, PTE_WRITABLE)?;
            pt.map_2m(HHDM_OFFSET + addr, addr, PTE_WRITABLE | PTE_NO_EXECUTE)?;
            addr += 2 * 1024 * 1024;
        }
        if let Some(fb_info) = fb {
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
        let mut addr = 0u64;
        while addr < max_phys {
            let is_dev = classify_chunk_as_device(addr, mmap_buf_phys, count, desc_size);
            let extra = if is_dev { PTE_DEVICE } else { 0 };
            pt.map_2m(addr, addr, PTE_WRITABLE | extra)?;
            pt.map_2m(HHDM_OFFSET + addr, addr, PTE_WRITABLE | PTE_NO_EXECUTE | extra)?;
            addr += 2 * 1024 * 1024;
        }
        for i in 0..count {
            let d =
                unsafe { &*((mmap_buf_phys + (i * desc_size) as u64) as *const MemoryDescriptor) };
            if d.number_of_pages == 0 || !is_uefi_mmio_type(d.r#type) {
                continue;
            }
            let mmio_start = d.physical_start & !0x1f_ffff;
            let mmio_end =
                (d.physical_start.saturating_add(d.number_of_pages.saturating_mul(4096)) + 0x1f_ffff)
                    & !0x1f_ffff;
            if mmio_end <= max_phys {
                continue;
            }
            let mut p = mmio_start.max(max_phys);
            while p < mmio_end {
                pt.map_2m(HHDM_OFFSET + p, p, PTE_WRITABLE | PTE_NO_EXECUTE | PTE_DEVICE)?;
                p += 2 * 1024 * 1024;
            }
        }
        if let Some(fb_info) = fb {
            let fb_start = fb_info.phys_base & !0x1f_ffff;
            let fb_end = (fb_info.phys_base + fb_info.size_bytes + 0x1f_ffff) & !0x1f_ffff;
            let mut p = fb_start;
            while p < fb_end {
                pt.map_2m(HHDM_OFFSET + p, p, PTE_WRITABLE | PTE_WC | PTE_NO_EXECUTE)?;
                p += 2 * 1024 * 1024;
            }
        }
    }

    Ok(())
}

pub(crate) fn copy_exit_regions(
    mmap_buf_phys: u64,
    map_size: usize,
    desc_size: usize,
    regions_phys: u64,
    max_regions: usize,
) -> usize {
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
    written
}
