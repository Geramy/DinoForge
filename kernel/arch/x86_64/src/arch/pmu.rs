//! x86_64 Intel/AMD CPUID hybrid topology classification and architectural PMU stall probing.

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use kernel_hal::platform::{CoreClass, PmuStallSample};
use kernel_hal::CpuId;

/// Decodes Intel `CPUID.(EAX=1AH, ECX=0):EAX[31:24]` hybrid core-type byte.
#[inline]
pub const fn cpuid_hybrid_to_core_class(core_type: u8) -> CoreClass {
    match core_type {
        0x40 => CoreClass::Performance,
        0x20 => CoreClass::Efficiency,
        _ => CoreClass::Symmetric,
    }
}

pub(super) fn core_class_impl(cpu: CpuId) -> CoreClass {
    #[cfg(target_arch = "x86_64")]
    {
        let _ = cpu;
        let max_leaf: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 0u32 => max_leaf,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        if max_leaf < 0x1A {
            return CoreClass::Symmetric;
        }
        let edx7: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 7u32 => _,
                inout("ecx") 0u32 => _,
                out("edx") edx7,
                options(nomem, preserves_flags)
            );
        }
        if (edx7 & (1 << 15)) == 0 {
            return CoreClass::Symmetric;
        }
        let eax1a: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 0x1Au32 => eax1a,
                inout("ecx") 0u32 => _,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        cpuid_hybrid_to_core_class((eax1a >> 24) as u8)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = cpu;
        CoreClass::Symmetric
    }
}

pub(super) fn pmu_supported_impl() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let max_leaf: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 0u32 => max_leaf,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        if max_leaf < 0x0A {
            return false;
        }
        let eax_a: u32;
        let ebx_a: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "mov {ebx_out:e}, ebx",
                "pop rbx",
                inout("eax") 0x0Au32 => eax_a,
                inout("ecx") 0u32 => _,
                ebx_out = out(reg) ebx_a,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        let pmu_ver = eax_a & 0xFF;
        let num_gp = (eax_a >> 8) & 0xFF;
        let llc_miss_unavailable = (ebx_a & (1 << 4)) != 0;
        pmu_ver >= 2 && num_gp >= 1 && !llc_miss_unavailable
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

pub(super) fn read_pmu_llc_stall_impl() -> Option<PmuStallSample> {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if !pmu_supported_impl() {
            return None;
        }
        let read_msr = |msr: u32| -> u64 {
            let lo: u32;
            let hi: u32;
            unsafe {
                asm!(
                    "rdmsr",
                    in("ecx") msr,
                    out("eax") lo,
                    out("edx") hi,
                    options(nomem, nostack, preserves_flags)
                );
            }
            ((hi as u64) << 32) | (lo as u64)
        };
        let evtsel0 = read_msr(0x186); // IA32_PERFEVTSEL0
        // Must be enabled (bit 22) and programmed for LLC misses (event 0x2E, umask 0x41).
        if (evtsel0 & (1 << 22)) == 0 || (evtsel0 & 0xFFFF) != 0x412E {
            return None;
        }
        let llc_misses = read_msr(0xC1); // IA32_PMC0
        let cycles = read_msr(0x30A); // IA32_FIXED_CTR1
        let llc_stalled = cycles > 0 && llc_misses.saturating_mul(256) >= cycles;
        Some(PmuStallSample {
            cycles,
            llc_misses,
            llc_stalled,
        })
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        None
    }
}
