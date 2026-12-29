//! Real AArch64 EL1 MMU enable + higher-half kernel handoff (`br kernel_entry` with `x0 = &BootInfo`).

use boot_stage_core::board::KernelJumpArgs;
use core::arch::asm;

/// `MAIR_EL1` encoding matching `boot_stage_core::paging::PageTableDialect::AArch64` and
/// `kernel/arch/aarch64/src/paging`:
/// - Attr0 = `0xFF` (Normal Inner/Outer Write-Back Read/Write-Allocate)
/// - Attr1 = `0x44` (Normal Inner/Outer Non-Cacheable / Write-Combining)
/// - Attr2 = `0x00` (Device-nGnRnE)
const MAIR_EL1_VALUE: u64 = 0x0000_0000_0000_44FF;

/// Base `TCR_EL1` encoding (without `IPS`):
/// - `T0SZ = 16`, `T1SZ = 16` (48-bit VA windows)
/// - `TG0 = 0b00` (4 KiB), `TG1 = 0b10` (4 KiB)
/// - `SH0 = 0b11`, `SH1 = 0b11` (Inner Shareable)
/// - `IRGN0/1 = 0b01`, `ORGN0/1 = 0b01` (WBWA)
const TCR_EL1_BASE: u64 = 16
    | (1 << 8)
    | (1 << 10)
    | (3 << 12)
    | (16 << 16)
    | (1 << 24)
    | (1 << 26)
    | (3 << 28)
    | (2 << 30);

/// Bits cleared in `SCTLR_EL1`: `A` (1), `WXN` (19), `E0E` (24), `EE` (25).
const SCTLR_EL1_CLEAR: u64 = (1 << 1) | (1 << 19) | (1 << 24) | (1 << 25);

/// Bits set in `SCTLR_EL1`: `M` (0), `C` (2), `SA` (3), `SA0` (4), `EOS` (11),
/// `I` (12), `DZE` (14), `UCT` (15), `EIS` (22), `SPAN` (23), `UCI` (26).
const SCTLR_EL1_SET: u64 = (1 << 0)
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

/// Reads CPU `ID_AA64MMFR0_EL1.PARange` and clamps it to 48-bit IPS (`<= 5`) for `TCR_EL1`.
#[inline(always)]
fn compute_tcr_el1() -> u64 {
    let mmfr0: u64;
    unsafe { asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack)) };
    let pa_range = (mmfr0 & 0xF).min(5);
    TCR_EL1_BASE | (pa_range << 32)
}

/// Returns `(runtime_image_start, link_image_start, image_copy_bytes)` using PC-relative `adrp`.
pub fn image_load_bounds() -> (u64, u64, usize) {
    let runtime_start: u64;
    let runtime_bss: u64;
    unsafe {
        asm!(
            "adrp {start}, _image_start",
            "add {start}, {start}, :lo12:_image_start",
            "adrp {bss}, __bss_start",
            "add {bss}, {bss}, :lo12:__bss_start",
            start = out(reg) runtime_start,
            bss = out(reg) runtime_bss,
            options(nomem, nostack)
        );
    }
    const LINK_BASE: u64 = 0x8008_0000;
    let copy_len = runtime_bss.saturating_sub(runtime_start) as usize;
    (runtime_start, LINK_BASE, copy_len)
}

/// Self-relocates the flat Stage-1 image from `src_phys` to its linked address `dst_phys`
/// (`0x8008_0000`), invalidates the instruction cache, and re-enters `_start(fdt_ptr)`.
///
/// # Safety
/// `[dst_phys, dst_phys + copy_len)` must be writable, non-overlapping RAM.
pub unsafe fn relocate_and_restart(src_phys: u64, dst_phys: u64, copy_len: usize, fdt_ptr: u64) -> ! {
    unsafe {
        core::ptr::copy_nonoverlapping(src_phys as *const u8, dst_phys as *mut u8, copy_len);
        let entry = dst_phys + 0x40;
        asm!(
            "dsb sy",
            "ic iallu",
            "dsb sy",
            "isb",
            "mov x0, {fdt}",
            "br {entry}",
            fdt = in(reg) fdt_ptr,
            entry = in(reg) entry,
            options(noreturn)
        );
    }
}

/// Programs `MAIR_EL1`, `TCR_EL1`, `TTBR0_EL1`, `TTBR1_EL1`, enables the AArch64 EL1 MMU +
/// instruction/data caches, switches `SP` to the higher-half kernel stack, sets `x0 = boot_info_virt`,
/// and branches directly to `args.entry_virt`.
///
/// # Safety
/// Must be called at EL1 with valid 4-level AArch64 page tables identity-mapping the currently
/// executing instruction stream in `TTBR0_EL1` and mapping `entry_virt`, `stack_top_virt`, and
/// `boot_info_virt` in `TTBR1_EL1`.
pub unsafe fn jump_to_kernel(args: &KernelJumpArgs) -> ! {
    let ttbr0_phys = args.root_phys;
    let ttbr1_phys = if args.high_root_phys != 0 {
        args.high_root_phys
    } else {
        args.root_phys
    };
    let tcr = compute_tcr_el1();
    let stack_top = args.stack_top_virt & !15;
    let boot_info = args.boot_info_virt;
    let entry = args.entry_virt;

    unsafe {
        asm!(
            "msr daifset, #0xf",
            // Enable FP/SIMD in EL1/EL0 (CPACR_EL1.FPEN = 0b11)
            "mrs x9, cpacr_el1",
            "orr x9, x9, #(3 << 20)",
            "msr cpacr_el1, x9",
            // Allow EL0 counter/timer access (EL0PCTEN | EL0VCTEN)
            "mrs x9, cntkctl_el1",
            "orr x9, x9, #3",
            "msr cntkctl_el1, x9",
            "isb",
            // Ensure MMU is disabled while swapping translation registers
            "dsb sy",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",
            "msr sctlr_el1, x9",
            "isb",
            // Program MAIR_EL1, TCR_EL1, TTBR0_EL1, TTBR1_EL1 and invalidate TLBs
            "msr mair_el1, x20",
            "msr tcr_el1, x21",
            "msr ttbr0_el1, x22",
            "msr ttbr1_el1, x23",
            "isb",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            // Enable MMU + D-cache + I-cache in SCTLR_EL1 and invalidate I-cache
            "mrs x9, sctlr_el1",
            "bic x9, x9, x27",
            "orr x9, x9, x28",
            "msr sctlr_el1, x9",
            "dsb sy",
            "ic iallu",
            "dsb sy",
            "isb",
            // Switch to higher-half kernel stack and branch to _start(x0 = &BootInfo)
            "mov sp, x24",
            "mov x0, x25",
            "br x26",
            in("x20") MAIR_EL1_VALUE,
            in("x21") tcr,
            in("x22") ttbr0_phys,
            in("x23") ttbr1_phys,
            in("x24") stack_top,
            in("x25") boot_info,
            in("x26") entry,
            in("x27") SCTLR_EL1_CLEAR,
            in("x28") SCTLR_EL1_SET,
            options(noreturn)
        );
    }
}
