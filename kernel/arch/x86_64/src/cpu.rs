#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_arch = "x86_64")]
use crate::{idt, simd_mem};

static LAZY_SIMD_TRAP_ARMED: AtomicBool = AtomicBool::new(false);

/// Enables SSE/FXSR/XSAVE/AVX/AVX-512 state and configures the widest active SIMD memory engine.
pub fn enable_simd_and_xsave() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 &= !(1 << 2);
        cr0 |= 1 << 1;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let ecx: u32;
        let edx: u32;
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => _,
            out("ecx") ecx,
            out("edx") edx,
            options(nomem, preserves_flags)
        );
        let has_fxsr = (edx & (1 << 24)) != 0;
        let has_xsave = (ecx & (1 << 26)) != 0;
        let has_avx = (ecx & (1 << 28)) != 0;

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        if has_fxsr {
            cr4 |= (1 << 9) | (1 << 10);
        }
        if has_xsave {
            cr4 |= 1 << 18;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        let mut detected_tier = simd_mem::SIMD_TIER_SSE2;
        if has_xsave {
            // Probe CPUID leaf 7 subleaf 0 for AVX2 (EBX bit 5) and AVX-512F (EBX bit 16)
            let max_leaf: u32;
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 0u32 => max_leaf,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags)
            );
            let mut has_avx2 = false;
            let mut has_avx512f = false;
            if max_leaf >= 7 {
                let ebx7: u32;
                asm!(
                    "push rbx",
                    "cpuid",
                    "mov {ebx_out:e}, ebx",
                    "pop rbx",
                    inout("eax") 7u32 => _,
                    inout("ecx") 0u32 => _,
                    ebx_out = out(reg) ebx7,
                    out("edx") _,
                    options(nomem, preserves_flags)
                );
                has_avx2 = (ebx7 & (1 << 5)) != 0;
                has_avx512f = (ebx7 & (1 << 16)) != 0;
            }

            let mut xcr0: u64 = 0b11; // x87 + SSE
            if has_avx {
                xcr0 |= 1 << 2; // AVX (256-bit YMM)
                if has_avx2 {
                    detected_tier = simd_mem::SIMD_TIER_AVX2;
                }
                if has_avx512f {
                    xcr0 |= (1 << 5) | (1 << 6) | (1 << 7); // opmask + ZMM_Hi256 + Hi16_ZMM (512-bit)
                    detected_tier = simd_mem::SIMD_TIER_AVX512;
                }
            }
            if max_leaf >= 0xD {
                let supported_lo: u32;
                let supported_hi: u32;
                asm!(
                    "push rbx",
                    "cpuid",
                    "pop rbx",
                    inout("eax") 0xDu32 => supported_lo,
                    inout("ecx") 0u32 => _,
                    out("edx") supported_hi,
                    options(nomem, preserves_flags)
                );
                let supported = ((supported_hi as u64) << 32) | (supported_lo as u64);
                xcr0 &= supported;
                if (xcr0 & 0b11) != 0b11 {
                    xcr0 = 0b11;
                }
            }
            let eax = xcr0 as u32;
            let edx_x = (xcr0 >> 32) as u32;
            asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") eax,
                in("edx") edx_x,
                options(nomem, nostack, preserves_flags)
            );

            // Verify XSAVE area size fits within our 2688B 64B-aligned save buffer
            let mut save_size = 576u32;
            if max_leaf >= 0xD {
                asm!(
                    "push rbx",
                    "cpuid",
                    "mov {size_out:e}, ebx",
                    "pop rbx",
                    inout("eax") 0xDu32 => _,
                    inout("ecx") 0u32 => _,
                    size_out = out(reg) save_size,
                    out("edx") _,
                    options(nomem, preserves_flags)
                );
            }
            if (save_size as usize) <= idt::XSAVE_AREA_SIZE {
                idt::configure_xsave(idt::XSAVE_MODE_XSAVE, xcr0);
            } else if has_fxsr {
                idt::configure_xsave(idt::XSAVE_MODE_FXSAVE, 0);
            } else {
                idt::configure_xsave(idt::XSAVE_MODE_NONE, 0);
            }
        } else if has_fxsr {
            idt::configure_xsave(idt::XSAVE_MODE_FXSAVE, 0);
        } else {
            idt::configure_xsave(idt::XSAVE_MODE_NONE, 0);
        }
        simd_mem::set_active_width(detected_tier);
    }
}

/// Arms x86_64 lazy FPU/SSE/AVX trapping (`CR0.TS = 1`, triggering `#NM` vector 7 on user use).
#[inline]
pub fn arm_lazy_simd_trap() {
    LAZY_SIMD_TRAP_ARMED.store(true, Ordering::Release);
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 |= 1 << 3;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));
    }
}

/// Clears `CR0.TS` (`clts`) so SSE/AVX/x87 execute without `#NM` faults.
#[inline]
pub fn disarm_lazy_simd_trap() {
    LAZY_SIMD_TRAP_ARMED.store(false, Ordering::Release);
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("clts", options(nomem, nostack, preserves_flags));
    }
}

/// Returns `true` if `CR0.TS` is currently armed.
#[inline]
pub fn is_lazy_simd_trap_armed() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let cr0: u64;
        unsafe { asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags)) };
        (cr0 & (1 << 3)) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        LAZY_SIMD_TRAP_ARMED.load(Ordering::Acquire)
    }
}

/// Queries CPUID leaf `0x8000_001F` (AMD Encrypted Memory Capabilities / SEV-SNP).
pub fn probe_sev_snp_cpuid() -> drv_sec_amd_psp::SevSnpInfo {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let max_ext: u32;
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0x8000_0000u32 => max_ext,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags)
        );
        if max_ext < 0x8000_001F {
            return drv_sec_amd_psp::SevSnpInfo::default();
        }
        let eax: u32;
        let ebx: u32;
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") 0x8000_001Fu32 => eax,
            ebx_out = out(reg) ebx,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags)
        );
        drv_sec_amd_psp::SevSnpInfo::from_cpuid_regs(eax, ebx)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        drv_sec_amd_psp::SevSnpInfo::default()
    }
}
