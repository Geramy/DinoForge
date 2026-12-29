//! ARM64 `MIDR_EL1` hybrid topology decoding and PMU architectural stall counter reads.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::arch::asm;
use kernel_hal::CpuId;
use kernel_hal::platform::{CoreClass, PmuStallSample};

/// Decodes an ARM64 `MIDR_EL1` value into [`CoreClass::Performance`] vs [`CoreClass::Efficiency`].
pub const fn midr_to_core_class(midr: u64) -> CoreClass {
    let implementer = ((midr >> 24) & 0xFF) as u8;
    let part_num = ((midr >> 4) & 0xFFF) as u16;
    match implementer {
        // ARM Ltd.
        0x41 => match part_num {
            // Cortex-A53 / A55 / A510 / A520 (Efficiency / LITTLE cores)
            0xD03 | 0xD05 | 0xD46 | 0xD80 => CoreClass::Efficiency,
            // Cortex-A57/A72/A73/A75/A76/A77/A78/X1/A710/X2/A715/X3/A720/X4/X925/A725 & Neoverse
            0xD07 | 0xD08 | 0xD09 | 0xD0A | 0xD0B | 0xD0C | 0xD0D | 0xD40 | 0xD41
            | 0xD44 | 0xD47 | 0xD48 | 0xD49 | 0xD4D | 0xD4E | 0xD4F | 0xD81 | 0xD82
            | 0xD85 | 0xD87 => CoreClass::Performance,
            _ => CoreClass::Symmetric,
        },
        // Apple Silicon (Icestorm/Blizzard/Sawtooth/Donan-E even parts vs Firestorm/Avalanche/Everest/M-P odd parts)
        0x61 => match part_num {
            0x020 | 0x022 | 0x024 | 0x028 | 0x032 | 0x042 => CoreClass::Efficiency,
            0x021 | 0x023 | 0x025 | 0x029 | 0x033 | 0x043 => CoreClass::Performance,
            _ => CoreClass::Symmetric,
        },
        // Qualcomm Oryon P-cores
        0x51 => match part_num {
            0x001 => CoreClass::Performance,
            _ => CoreClass::Symmetric,
        },
        _ => CoreClass::Symmetric,
    }
}

pub(super) fn core_class_impl(cpu: CpuId) -> CoreClass {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let midr: u64;
        unsafe { asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
        let decoded = midr_to_core_class(midr);
        if decoded != CoreClass::Symmetric {
            return decoded;
        }
        let _ = cpu;
        CoreClass::Symmetric
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = cpu;
        CoreClass::Symmetric
    }
}

pub(super) fn pmu_supported_impl() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let dfr0: u64;
        unsafe { asm!("mrs {}, id_aa64dfr0_el1", out(reg) dfr0, options(nomem, nostack)) };
        let pmu_ver = (dfr0 >> 8) & 0xF;
        pmu_ver >= 1 && pmu_ver != 0xF
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

pub(super) fn read_pmu_llc_stall_impl() -> Option<PmuStallSample> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        if !pmu_supported_impl() {
            return None;
        }
        let pmcr: u64;
        unsafe { asm!("mrs {}, pmcr_el0", out(reg) pmcr, options(nomem, nostack)) };
        let num_ctrs = (pmcr >> 11) & 0x1F;
        if (pmcr & 1) == 0 || num_ctrs == 0 {
            return None;
        }
        let cycles: u64;
        let ty0: u64;
        let cnt0: u64;
        unsafe {
            asm!("mrs {}, pmccntr_el0", out(reg) cycles, options(nomem, nostack));
            asm!("mrs {}, pmevtyper0_el0", out(reg) ty0, options(nomem, nostack));
            asm!("mrs {}, pmevcntr0_el0", out(reg) cnt0, options(nomem, nostack));
        }
        let evt = ty0 & 0xFFFF;
        // Verify counter 0 is armed for L2D/L3D/LL cache refill/miss (0x17, 0x2A, 0x37).
        if evt != 0x17 && evt != 0x2A && evt != 0x37 {
            return None;
        }
        // Consider stalled when >= 1 LLC miss per 256 cycles.
        let llc_stalled = cycles > 0 && cnt0.saturating_mul(256) >= cycles;
        Some(PmuStallSample {
            cycles,
            llc_misses: cnt0,
            llc_stalled,
        })
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}
