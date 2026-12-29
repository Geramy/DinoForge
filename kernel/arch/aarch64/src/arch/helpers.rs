//! AArch64 hardware CRC32C, I-cache PoU coherency, and lazy FP/NEON context helpers.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_hal::Arch;

use super::Aarch64Arch;
use crate::context;

static LAZY_SIMD_TRAP_ARMED: [AtomicBool; 64] = [const { AtomicBool::new(false) }; 64];

pub(super) fn crc32c_impl(data: &[u8]) -> u32 {
    #[cfg(target_feature = "crc")]
    {
        let mut crc: u32 = !0;
        let mut i = 0;
        while i + 8 <= data.len() {
            let chunk = u64::from_le_bytes([
                data[i],
                data[i + 1],
                data[i + 2],
                data[i + 3],
                data[i + 4],
                data[i + 5],
                data[i + 6],
                data[i + 7],
            ]);
            unsafe {
                asm!(
                    "crc32cx {crc:w}, {crc:w}, {chunk:x}",
                    crc = inout(reg) crc,
                    chunk = in(reg) chunk,
                    options(pure, nomem, nostack)
                );
            }
            i += 8;
        }
        while i < data.len() {
            let byte = data[i] as u32;
            unsafe {
                asm!(
                    "crc32cb {crc:w}, {crc:w}, {b:w}",
                    crc = inout(reg) crc,
                    b = in(reg) byte,
                    options(pure, nomem, nostack)
                );
            }
            i += 1;
        }
        !crc
    }
    #[cfg(not(target_feature = "crc"))]
    {
        kernel_hal::crc32c_sw(data)
    }
}

#[inline]
pub const fn decode_ctr_el0_strides(ctr: u64) -> (u64, u64) {
    let d_line = 4u64 << ((ctr >> 16) & 0xf);
    let i_line = 4u64 << (ctr & 0xf);
    (
        if d_line < 16 { 16 } else { d_line },
        if i_line < 16 { 16 } else { i_line },
    )
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
fn cache_line_strides() -> (u64, u64) {
    let ctr: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    decode_ctr_el0_strides(ctr)
}

#[inline]
pub(crate) fn clean_dcache_pou_range(va: u64, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let (d_line, _) = cache_line_strides();
        let mut addr = va & !(d_line - 1);
        let end = va.saturating_add(len as u64);
        unsafe {
            while addr < end {
                asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags));
                addr += d_line;
            }
            asm!("dsb ish", options(nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    let _ = (va, len);
}

#[inline]
pub(super) fn flush_icache_range_impl(va: u64, len: usize, _cache_line: usize) {
    if len == 0 {
        return;
    }
    clean_dcache_pou_range(va, len);
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let (_, i_line) = cache_line_strides();
        let end = va.saturating_add(len as u64);
        let mut i_addr = va & !(i_line - 1);
        unsafe {
            while i_addr < end {
                asm!("ic ivau, {}", in(reg) i_addr, options(nostack, preserves_flags));
                i_addr += i_line;
            }
            asm!("dsb ish; isb", options(nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    let _ = (va, len);
}

/// Normalizes `CPACR_EL1`, `CNTKCTL_EL1`, and `SCTLR_EL1` identically on BSP and APs.
pub(crate) fn normalize_cpu_sysregs() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        // Enable FP/NEON/ASIMD in EL1 and EL0 (CPACR_EL1.FPEN = 0b11).
        let mut cpacr: u64;
        asm!("mrs {}, cpacr_el1", out(reg) cpacr, options(nomem, nostack));
        cpacr |= 0b11 << 20;
        asm!("msr cpacr_el1, {}; isb", in(reg) cpacr, options(nomem, nostack));

        // Allow EL0 reads of physical/virtual counters and frequency (`EL0PCTEN | EL0VCTEN`).
        let mut cntkctl: u64;
        asm!("mrs {}, cntkctl_el1", out(reg) cntkctl, options(nomem, nostack));
        cntkctl |= 0b11;
        asm!("msr cntkctl_el1, {}; isb", in(reg) cntkctl, options(nomem, nostack));

        // Normalize SCTLR_EL1 across UEFI BSP and PSCI APs:
        // set SA|SA0|EOS|DZE|UCT|EIS|SPAN|UCI (+M|C|I), clear A|WXN|E0E|EE.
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
        let mut sctlr: u64;
        asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
        sctlr = (sctlr & !SCTLR_CLEAR) | SCTLR_SET;
        asm!("msr sctlr_el1, {}; isb", in(reg) sctlr, options(nomem, nostack));
    }
}

#[inline]
pub(super) fn arm_lazy_simd_trap_impl<const PAGE_SIZE_BYTES: usize>() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let cpu = (Aarch64Arch::<PAGE_SIZE_BYTES>::cpu_id().0 as usize) % 64;
        LAZY_SIMD_TRAP_ARMED[cpu].store(true, Ordering::Release);
        unsafe {
            let mut cpacr: u64;
            asm!("mrs {}, cpacr_el1", out(reg) cpacr, options(nomem, nostack));
            // FPEN = 0b01: EL1 NEON/FP enabled, EL0 traps lazily on first FP/NEON access.
            cpacr = (cpacr & !(0b11 << 20)) | (0b01 << 20);
            asm!("msr cpacr_el1, {}; isb", in(reg) cpacr, options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = PAGE_SIZE_BYTES;
        LAZY_SIMD_TRAP_ARMED[0].store(true, Ordering::Release);
    }
}

#[inline]
pub(super) fn disarm_lazy_simd_trap_impl<const PAGE_SIZE_BYTES: usize>() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let cpu = (Aarch64Arch::<PAGE_SIZE_BYTES>::cpu_id().0 as usize) % 64;
        LAZY_SIMD_TRAP_ARMED[cpu].store(false, Ordering::Release);
        unsafe {
            let mut cpacr: u64;
            asm!("mrs {}, cpacr_el1", out(reg) cpacr, options(nomem, nostack));
            cpacr |= 0b11 << 20;
            asm!("msr cpacr_el1, {}; isb", in(reg) cpacr, options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = PAGE_SIZE_BYTES;
        LAZY_SIMD_TRAP_ARMED[0].store(false, Ordering::Release);
    }
}

#[inline]
pub(super) fn is_lazy_simd_trap_armed_impl() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let cpacr: u64;
        unsafe { asm!("mrs {}, cpacr_el1", out(reg) cpacr, options(nomem, nostack)) };
        ((cpacr >> 20) & 0b11) == 0b01
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        LAZY_SIMD_TRAP_ARMED[0].load(Ordering::Acquire)
    }
}

pub(super) unsafe fn switch_context_lazy_impl<const PAGE_SIZE_BYTES: usize>(
    old: *mut context::Aarch64Context,
    new: *const context::Aarch64Context,
    old_simd_dirty: bool,
    new_simd_dirty: bool,
) {
    if !old.is_null() {
        unsafe { (*old).simd_dirty = old_simd_dirty as u64 };
    }
    if !old_simd_dirty && !new_simd_dirty {
        Aarch64Arch::<PAGE_SIZE_BYTES>::arm_lazy_simd_trap();
        unsafe { context::dinoforge_aarch64_switch_gpr_only(old, new) };
        return;
    }
    if old_simd_dirty && !new_simd_dirty {
        unsafe { context::dinoforge_aarch64_save_simd(old) };
        Aarch64Arch::<PAGE_SIZE_BYTES>::arm_lazy_simd_trap();
        unsafe { context::dinoforge_aarch64_switch_gpr_only(old, new) };
        return;
    }
    if !old_simd_dirty && new_simd_dirty {
        Aarch64Arch::<PAGE_SIZE_BYTES>::disarm_lazy_simd_trap();
        unsafe {
            context::dinoforge_aarch64_restore_simd(new);
            context::dinoforge_aarch64_switch_gpr_only(old, new);
        }
        return;
    }
    Aarch64Arch::<PAGE_SIZE_BYTES>::disarm_lazy_simd_trap();
    unsafe { context::dinoforge_aarch64_switch(old, new) };
}
