//! HHDM, MMIO device classification, and framebuffer page-table mapping helpers.

use runtime_abi::FramebufferInfo;

use crate::board::BoardMemoryRegion;
use crate::paging::{PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE, PageTableBuilder, PageTableDialect};

/// Returns `true` if a 2 MiB physical chunk overlaps MMIO or has no RAM backing.
pub fn classify_chunk_as_device(chunk_start: u64, regions: &[BoardMemoryRegion]) -> bool {
    let chunk_end = chunk_start.saturating_add(2 * 1024 * 1024);
    let mut overlaps_ram = false;

    for r in regions {
        if r.len == 0 {
            continue;
        }
        let r_end = r.base.saturating_add(r.len);
        if r_end <= chunk_start || r.base >= chunk_end {
            continue;
        }
        if r.is_mmio {
            return true;
        }
        if r.is_ram_backed {
            overlaps_ram = true;
        }
    }
    !overlaps_ram
}

/// Maps `[0, max_phys)` identity and HHDM windows (`2 MiB` pages), high MMIO apertures, and
/// write-combining framebuffer ranges according to the board's [`PageTableDialect`].
pub fn map_hhdm_and_framebuffer(
    pt: &mut PageTableBuilder,
    hhdm_offset: u64,
    max_phys: u64,
    fb: Option<&FramebufferInfo>,
    regions: &[BoardMemoryRegion],
) -> Result<(), &'static str> {
    let classify_device = !matches!(pt.dialect(), PageTableDialect::X86_64);
    let mut addr = 0u64;
    while addr < max_phys {
        let extra = if classify_device && classify_chunk_as_device(addr, regions) {
            PTE_DEVICE
        } else {
            0
        };
        pt.map_2m(addr, addr, PTE_WRITABLE | extra)?;
        pt.map_2m(hhdm_offset + addr, addr, PTE_WRITABLE | PTE_NO_EXECUTE | extra)?;
        addr += 2 * 1024 * 1024;
    }

    if classify_device {
        for r in regions {
            if r.len == 0 || !r.is_mmio {
                continue;
            }
            let mmio_start = r.base & !0x1f_ffff;
            let mmio_end = (r.base.saturating_add(r.len) + 0x1f_ffff) & !0x1f_ffff;
            if mmio_end <= max_phys {
                continue;
            }
            let mut p = mmio_start.max(max_phys);
            while p < mmio_end {
                pt.map_2m(
                    hhdm_offset + p,
                    p,
                    PTE_WRITABLE | PTE_NO_EXECUTE | PTE_DEVICE,
                )?;
                p += 2 * 1024 * 1024;
            }
        }
    }

    if let Some(fb_info) = fb {
        let fb_start = fb_info.phys_base & !0x1f_ffff;
        let fb_end = (fb_info.phys_base + fb_info.size_bytes + 0x1f_ffff) & !0x1f_ffff;
        let mut p = fb_start;
        while p < fb_end {
            pt.map_2m(
                hhdm_offset + p,
                p,
                PTE_WRITABLE | PTE_WC | PTE_NO_EXECUTE,
            )?;
            p += 2 * 1024 * 1024;
        }
    }

    Ok(())
}
