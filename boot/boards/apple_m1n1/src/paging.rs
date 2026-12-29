//! Apple Silicon AArch64 paging & kernel jump trampoline (`TTBR0_EL1` + `TTBR1_EL1` HHDM).

pub const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const APPLE_16K_PAGE_SIZE: u64 = 16384;
pub const APPLE_4K_PAGE_SIZE: u64 = 4096;

/// Cleans D-cache lines to PoU across `[va, va + len)` on bare-metal AArch64.
pub fn clean_dcache_pou_range(va: u64, len: usize) {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        if len == 0 {
            return;
        }
        let ctr: u64;
        unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
        let d_line = (4u64 << ((ctr >> 16) & 0xf)).max(16);
        let mut addr = va & !(d_line - 1);
        let end = va.saturating_add(len as u64);
        unsafe {
            while addr < end {
                core::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags));
                addr += d_line;
            }
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    let _ = (va, len);
}

/// Computes Apple Silicon `TCR_EL1` for 48-bit VA (`4 KiB` or `16 KiB` granule).
pub const fn apple_tcr_el1(use_16k_granule: bool) -> u64 {
    let (tg0, tg1) = if use_16k_granule { (2u64, 1u64) } else { (0u64, 2u64) };
    16 | (1 << 8)
        | (1 << 10)
        | (3 << 12)
        | (tg0 << 14)
        | (16 << 16)
        | (1 << 24)
        | (1 << 26)
        | (3 << 28)
        | (tg1 << 30)
        | (5 << 32)
}

/// Switches page tables (`TTBR0_EL1`, `TTBR1_EL1`) and branches to `_start(boot_info_virt)`.
///
/// # Safety
/// Bare-metal AArch64 EL1 only, with valid identity + higher-half mappings active.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn jump_to_kernel(
    ttbr0_phys: u64,
    ttbr1_phys: u64,
    stack_top_virt: u64,
    boot_info_virt: u64,
    entry_virt: u64,
    use_16k_granule: bool,
) -> ! {
    let mair: u64 = 0x0000_0000_0000_44FF;
    let tcr: u64 = apple_tcr_el1(use_16k_granule);
    const SCTLR_CLEAR: u64 = (1 << 1) | (1 << 19) | (1 << 24) | (1 << 25);
    const SCTLR_SET: u64 = (1 << 0)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 11)
        | (1 << 12)
        | (1 << 14)
        | (1 << 15)
        | (1 << 22)
        | (1 << 23)
        | (1 << 26);

    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            "mrs x9, cpacr_el1",
            "orr x9, x9, #(3 << 20)",
            "msr cpacr_el1, x9",
            "mrs x9, cntkctl_el1",
            "orr x9, x9, #3",
            "msr cntkctl_el1, x9",
            "isb",
            "dsb sy",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",
            "msr sctlr_el1, x9",
            "isb",
            "msr mair_el1, x20",
            "msr tcr_el1, x21",
            "msr ttbr0_el1, x22",
            "msr ttbr1_el1, x23",
            "dsb sy",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            "mrs x9, sctlr_el1",
            "bic x9, x9, x27",
            "orr x9, x9, x28",
            "msr sctlr_el1, x9",
            "dsb sy",
            "ic iallu",
            "dsb sy",
            "isb",
            "mov sp, x24",
            "mov x0, x25",
            "br x26",
            in("x27") SCTLR_CLEAR,
            in("x28") SCTLR_SET,
            in("x20") mair,
            in("x21") tcr,
            in("x22") ttbr0_phys,
            in("x23") ttbr1_phys,
            in("x24") stack_top_virt & !15,
            in("x25") boot_info_virt,
            in("x26") entry_virt,
            options(noreturn)
        );
    }
}
