//! Shared AArch64 GICv2/GICv3 IRQ dispatch and end-of-interrupt handling.

use super::{
    GIC_ACTIVE, GICV2_ACTIVE, IRQ_TICKS, NEXT_TICK_CNT, PPI_VTIMER, SGI_RESCHED, TIMER_RELOAD,
    disable_spi, dispatch_registered_irq, invoke_resched_hook, invoke_timer_hook, send_resched_sgi,
    v2,
};
use core::arch::asm;
use core::sync::atomic::Ordering;

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_irq_handler() {
    if crate::apple::is_aic_active() {
        crate::apple::handle_aic_irq();
        return;
    }
    if !GIC_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let gicv2 = GICV2_ACTIVE.load(Ordering::Acquire);
    let iar = if gicv2 {
        v2::read_iar() as u64
    } else {
        let iar: u64;
        unsafe {
            asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nomem, nostack)); // ICC_IAR1_EL1
        }
        iar
    };
    let intid = if gicv2 {
        v2::irq_id(iar as u32)
    } else {
        (iar & 0x00FF_FFFF) as u32
    };
    if intid == PPI_VTIMER {
        let reload = TIMER_RELOAD.load(Ordering::Relaxed).max(1000);
        let mpidr: u64;
        let now_cnt: u64;
        unsafe {
            asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
            asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack));
        }
        let cpu = ((mpidr & 0xFF) as usize).min(15);
        let next_periodic = NEXT_TICK_CNT[cpu].load(Ordering::Relaxed);
        let early_subtick =
            next_periodic != 0 && now_cnt.saturating_add(reload / 4) < next_periodic;
        let next_tval = if early_subtick {
            next_periodic.saturating_sub(now_cnt).clamp(1, reload)
        } else {
            if cpu == 0 {
                IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
            }
            NEXT_TICK_CNT[cpu].store(now_cnt.saturating_add(reload), Ordering::Relaxed);
            reload
        };
        unsafe {
            asm!("msr cntv_tval_el0, {}; isb", in(reg) next_tval, options(nomem, nostack));
        }
        eoi(iar, gicv2);
        invoke_timer_hook();
        return;
    }
    if intid == SGI_RESCHED {
        eoi(iar, gicv2);
        invoke_resched_hook();
        return;
    }
    if intid < 1020 || intid >= 8192 {
        let vec = if intid >= 8192 { intid - 8192 } else { intid };
        let reg_handled = dispatch_registered_irq(vec);
        let hw_rc = crate::syscall::dispatch_hw_irq_code(vec);
        let handled = reg_handled || hw_rc > 0;
        if !handled && intid < 1020 && intid >= 32 {
            // Unhandled level-sensitive SPI: mask in GICD before EOI to prevent IRQ livelock.
            disable_spi(intid);
        }
        eoi(iar, gicv2);
        if hw_rc >= 2 {
            invoke_resched_hook();
        } else if reg_handled && hw_rc <= 0 {
            send_resched_sgi();
        }
    }
}

#[cfg(target_os = "none")]
#[inline]
fn eoi(iar: u64, gicv2: bool) {
    if gicv2 {
        v2::write_eoir(iar as u32);
    } else {
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack));
        }
    }
}
