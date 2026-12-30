//! ARM64 GICv3 Distributor (`GICD`), Redistributor (`GICR`), and System Register CPU
//! Interface (`ICC_*_EL1`) driver with ITS LPI support.

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::Ordering;

#[cfg(target_os = "none")]
use crate::mmio::{mmio_read32, mmio_write32, mmio_write64};

#[cfg(target_os = "none")]
use super::{PPI_VTIMER, its};
use super::{GIC_ACTIVE, MAX_IRQS};
#[cfg(target_os = "none")]
use super::SGI_RESCHED;

#[cfg(target_os = "none")]
const GICR_STRIDE: u64 = 0x0002_0000;
#[cfg(target_os = "none")]
const GICR_SGI_OFF: u64 = 0x0001_0000;

/// Configures and enables a GICv3 Shared Peripheral Interrupt (`irq_id >= 32`), routing to CPU 0.
pub(super) fn enable_spi_v3(irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        let gicd = super::gicd_va();
        unsafe {
            let word = (irq_id / 32) as u64;
            let bit = 1u32 << (irq_id % 32);
            // Group 1 NS (GICD_IGROUPR)
            let grp_addr = gicd + 0x080 + word * 4;
            let grp = mmio_read32(grp_addr);
            mmio_write32(grp_addr, grp | bit);
            // Priority 0x80 (GICD_IPRIORITYR)
            let prio_addr = gicd + 0x400 + ((irq_id / 4) as u64) * 4;
            let shift = (irq_id % 4) * 8;
            let prio = mmio_read32(prio_addr) & !(0xFFu32 << shift);
            mmio_write32(prio_addr, prio | (0x80u32 << shift));
            // Route SPI to CPU0 MPIDR 0 (GICD_IROUTER)
            mmio_write64(gicd + 0x6000 + (irq_id as u64) * 8, 0);
            // Enable SPI (GICD_ISENABLER)
            mmio_write32(gicd + 0x100 + word * 4, bit);
        }
    }
}

/// Masks a GICv3 Shared Peripheral Interrupt (`irq_id >= 32`) via `GICD_ICENABLER`.
pub(super) fn disable_spi_v3(irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        let gicd = super::gicd_va();
        unsafe {
            let word = (irq_id / 32) as u64;
            let bit = 1u32 << (irq_id % 32);
            mmio_write32(gicd + 0x180 + word * 4, bit);
        }
    }
}

/// Initializes GICv3 Distributor, CPU0 Redistributor, CPU Interface (`ICC_*_EL1`),
/// GICv3 ITS (when present), and arms the ARM Generic Virtual Timer (`CNTV`, PPI 27).
#[cfg(target_os = "none")]
pub(super) fn init_gicv3_and_timer(tick_hz: u32) -> u64 {
    let (freq, reload) = super::init_cntv_timer_params(tick_hz);
    let gicd = super::gicd_va();
    let gicr = super::gicc_or_gicr_va();
    let gicr_sgi = gicr + GICR_SGI_OFF;

    unsafe {
        // 1. Enable GICv3 Distributor (ARE_NS | EnableGrp1NS | EnableGrp0)
        mmio_write32(gicd + 0x000, (1 << 4) | (1 << 1) | 1);

        // 2. Wake CPU0 Redistributor (clear ProcessorSleep, wait for ChildrenAsleep == 0)
        let waker = mmio_read32(gicr + 0x014);
        mmio_write32(gicr + 0x014, waker & !(1 << 1));
        for _ in 0..100_000u32 {
            if (mmio_read32(gicr + 0x014) & (1 << 2)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // 3. Configure SGIs (0..15) + PPI 27 (Virtual Timer) as Group 1 NS, priority 0x80, enabled
        let igroup = mmio_read32(gicr_sgi + 0x080);
        mmio_write32(gicr_sgi + 0x080, igroup | 0xFFFF | (1 << PPI_VTIMER));
        mmio_write32(gicr_sgi + 0x400, 0x8080_8080);
        mmio_write32(
            gicr_sgi + 0x400 + ((PPI_VTIMER / 4) as u64) * 4,
            0x8080_8080,
        );
        mmio_write32(gicr_sgi + 0x100, 0xFFFF | (1 << PPI_VTIMER));

        // 4. Enable GICv3 System Register CPU Interface (ICC_SRE_EL1, ICC_PMR_EL1, ICC_IGRPEN1_EL1)
        asm!(
            "mrs x9, S3_0_C12_C12_5",  // ICC_SRE_EL1
            "orr x9, x9, #1",
            "msr S3_0_C12_C12_5, x9",
            "isb",
            "mov x9, #0xFF",
            "msr S3_0_C4_C6_0, x9",    // ICC_PMR_EL1
            "mov x9, #1",
            "msr S3_0_C12_C12_7, x9",  // ICC_IGRPEN1_EL1
            "isb",
            out("x9") _,
            options(nomem, nostack)
        );

        // 5. Arm ARM Generic Virtual Timer (`CNTV_TVAL_EL0` + `CNTV_CTL_EL0 = 1`)
        super::arm_cntv_timer_for_cpu(0, reload);
    }
    GIC_ACTIVE.store(true, Ordering::Release);
    its::init_gicv3_its();
    freq / 1000
}

#[cfg(not(target_os = "none"))]
pub(super) fn init_gicv3_and_timer(_tick_hz: u32) -> u64 {
    GIC_ACTIVE.store(true, Ordering::Release);
    62_500
}

/// Initializes a secondary AArch64 core's GICv3 Redistributor, LPI tables (when ITS is active),
/// `ICC_*_EL1` CPU interface, and `CNTV` virtual timer.
#[cfg(target_os = "none")]
pub(super) fn init_secondary_cpu_gicv3_and_timer(cpu_id: u64) {
    let gicr = super::gicc_or_gicr_va() + cpu_id * GICR_STRIDE;
    let gicr_sgi = gicr + GICR_SGI_OFF;
    let reload = super::TIMER_RELOAD.load(Ordering::Acquire).max(1000);
    unsafe {
        let waker = mmio_read32(gicr + 0x014);
        mmio_write32(gicr + 0x014, waker & !(1 << 1));
        for _ in 0..100_000u32 {
            if (mmio_read32(gicr + 0x014) & (1 << 2)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        its::configure_secondary_redistributor_lpis(gicr);

        let igroup = mmio_read32(gicr_sgi + 0x080);
        mmio_write32(gicr_sgi + 0x080, igroup | 0xFFFF | (1 << PPI_VTIMER));
        mmio_write32(gicr_sgi + 0x400, 0x8080_8080);
        mmio_write32(
            gicr_sgi + 0x400 + ((PPI_VTIMER / 4) as u64) * 4,
            0x8080_8080,
        );
        mmio_write32(gicr_sgi + 0x100, 0xFFFF | (1 << PPI_VTIMER));

        asm!(
            "mrs x9, S3_0_C12_C12_5", "orr x9, x9, #1", "msr S3_0_C12_C12_5, x9", "isb",
            "mov x9, #0xFF", "msr S3_0_C4_C6_0, x9",
            "mov x9, #1", "msr S3_0_C12_C12_7, x9", "isb",
            out("x9") _, options(nomem, nostack)
        );
        super::arm_cntv_timer_for_cpu(cpu_id, reload);
    }
}

#[cfg(not(target_os = "none"))]
pub(super) fn init_secondary_cpu_gicv3_and_timer(_cpu_id: u64) {}

/// Broadcasts `SGI_RESCHED` to all other CPUs via `ICC_SGI1R_EL1` (`IRM = 1`).
#[inline]
pub(super) fn send_resched_sgi_v3() {
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        let sgi1r: u64 = (1u64 << 40) | ((SGI_RESCHED as u64) << 24);
        unsafe {
            asm!("dsb ishst; msr S3_0_C12_C11_5, {}; isb", in(reg) sgi1r, options(nomem, nostack));
        }
    }
}

/// Acknowledges, dispatches, and EOIs an incoming GICv3 IRQ via `ICC_IAR1_EL1`/`ICC_EOIR1_EL1`.
#[cfg(target_os = "none")]
pub(super) fn handle_irq_v3() {
    let iar: u64;
    unsafe {
        asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nomem, nostack)); // ICC_IAR1_EL1
    }
    let intid = (iar & 0x00FF_FFFF) as u32;
    if intid == PPI_VTIMER {
        super::rearm_cntv_on_vtimer_irq();
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
        super::invoke_timer_hook();
        return;
    }
    if intid == SGI_RESCHED {
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
        super::invoke_resched_hook();
        return;
    }
    if intid < 1020 || intid >= 8192 {
        let vec = if intid >= 8192 { intid - 8192 } else { intid };
        let reg_handled = super::dispatch_registered_irq(vec);
        let hw_rc = crate::syscall::dispatch_hw_irq_code(vec);
        let handled = reg_handled || hw_rc > 0;
        if !handled && intid < 1020 && intid >= 32 {
            // Unhandled level-sensitive SPI: mask in GICD before EOI to prevent IRQ livelock.
            disable_spi_v3(intid);
        }
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
        if hw_rc >= 2 {
            super::invoke_resched_hook();
        } else if reg_handled && hw_rc <= 0 {
            send_resched_sgi_v3();
        }
    }
}
