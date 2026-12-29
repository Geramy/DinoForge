//! RISC-V 64-bit `Sv48` (`satp` mode 9) HHDM constants and kernel jump trampoline.

pub const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const SATP_MODE_SV48: u64 = 9 << 60;
const SATP_PPN_MASK: u64 = (1u64 << 44) - 1;

/// Computes the `satp` CSR value for an Sv48 root page table physical address.
pub const fn sv48_satp(root_phys: u64) -> u64 {
    SATP_MODE_SV48 | ((root_phys >> 12) & SATP_PPN_MASK)
}

/// Switches to `Sv48`, sets higher-half stack, passes `a0 = boot_info_virt`, jumps to `entry_virt`.
///
/// # Safety
/// Bare-metal `riscv64` S-mode only, with identity + HHDM/kernel mappings valid in `root_phys`.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub unsafe fn jump_to_kernel(
    root_phys: u64,
    stack_top_virt: u64,
    boot_info_virt: u64,
    entry_virt: u64,
) -> ! {
    let satp = sv48_satp(root_phys);
    unsafe {
        core::arch::asm!(
            "csrc sstatus, {sie}",
            "csrs sstatus, {sstatus_en}",
            "csrw sie, zero",
            "csrw sscratch, zero",
            "csrw satp, {satp}",
            "sfence.vma zero, zero",
            "mv sp, {stack}",
            "mv a0, {boot_info}",
            "jr {entry}",
            sie = in(reg) (1u64 << 1),
            sstatus_en = in(reg) ((1u64 << 13) | (1u64 << 18)),
            satp = in(reg) satp,
            stack = in(reg) (stack_top_virt & !15),
            boot_info = in(reg) boot_info_virt,
            entry = in(reg) entry_virt,
            options(noreturn)
        );
    }
}
