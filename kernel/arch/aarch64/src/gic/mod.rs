//! ARM64 GICv3 + ARM Generic Virtual Timer (`CNTV` PPI 27) hardware IRQ driver
//! with shared SPI/PPI handler registration and timer preemption hook.

mod its;

pub use its::{GITS_TRANSLATER_PHYS, configure_its_msi, is_its_active};

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(target_os = "none")]
use crate::mmio::{mmio_read32, mmio_write32, mmio_write64};

#[cfg(target_os = "none")]
const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
#[cfg(target_os = "none")]
const GICD_BASE: u64 = HHDM_OFFSET + 0x0800_0000;
#[cfg(target_os = "none")]
const GICR_BASE: u64 = HHDM_OFFSET + 0x080A_0000;
#[cfg(target_os = "none")]
const GICR_STRIDE: u64 = 0x0002_0000;
#[cfg(target_os = "none")]
const GICR_SGI_OFF: u64 = 0x0001_0000;
#[cfg(target_os = "none")]
const GICR_SGI_BASE: u64 = GICR_BASE + GICR_SGI_OFF;
#[cfg(target_os = "none")]
const PPI_VTIMER: u32 = 27;
pub const SGI_RESCHED: u32 = 1;

/// Maximum GICv3/AIC interrupt IDs supported by the static dispatch table (SGI 0..15, PPI 16..31, SPI 32..1019).
pub const MAX_IRQS: usize = 1020;

static IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static TIMER_RELOAD: AtomicU64 = AtomicU64::new(625_000);
#[cfg(target_os = "none")]
static TIMER_FREQ_HZ: AtomicU64 = AtomicU64::new(62_500_000);
#[cfg(target_os = "none")]
static NEXT_TICK_CNT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static GIC_ACTIVE: AtomicBool = AtomicBool::new(false);

static TIMER_HOOK: AtomicU64 = AtomicU64::new(0);
static RESCHED_HOOK: AtomicU64 = AtomicU64::new(0);
static IRQ_HANDLERS: [AtomicU64; MAX_IRQS] = [const { AtomicU64::new(0) }; MAX_IRQS];

/// Configures and enables a GICv3 Shared Peripheral Interrupt (`irq_id >= 32`), routing it to CPU 0.
pub fn enable_spi(irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        unsafe {
            let word = (irq_id / 32) as u64;
            let bit = 1u32 << (irq_id % 32);
            // Group 1 NS (GICD_IGROUPR)
            let grp_addr = GICD_BASE + 0x080 + word * 4;
            let grp = mmio_read32(grp_addr);
            mmio_write32(grp_addr, grp | bit);
            // Priority 0x80 (GICD_IPRIORITYR)
            let prio_addr = GICD_BASE + 0x400 + ((irq_id / 4) as u64) * 4;
            let shift = (irq_id % 4) * 8;
            let prio = mmio_read32(prio_addr) & !(0xFFu32 << shift);
            mmio_write32(prio_addr, prio | (0x80u32 << shift));
            // Route SPI to CPU0 MPIDR 0 (GICD_IROUTER)
            mmio_write64(GICD_BASE + 0x6000 + (irq_id as u64) * 8, 0);
            // Enable SPI (GICD_ISENABLER)
            mmio_write32(GICD_BASE + 0x100 + word * 4, bit);
        }
    }
}

/// Masks a GICv3 Shared Peripheral Interrupt (`irq_id >= 32`) via `GICD_ICENABLER`.
pub fn disable_spi(irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        unsafe {
            let word = (irq_id / 32) as u64;
            let bit = 1u32 << (irq_id % 32);
            mmio_write32(GICD_BASE + 0x180 + word * 4, bit);
        }
    }
}

/// Registers a hardware IRQ handler for `irq_id` (`0..1020`, covering SGIs, PPIs, SPIs, and AIC IRQs).
/// When GICv3 is active and `irq_id >= 32` (SPI), automatically configures and enables the SPI in GICD.
pub fn register_irq_handler(irq_id: u32, handler: fn(u32)) {
    let idx = irq_id as usize;
    if idx >= MAX_IRQS {
        return;
    }
    IRQ_HANDLERS[idx].store(handler as *const () as usize as u64, Ordering::Release);
    enable_spi(irq_id);
}

/// Clears a previously registered handler for `irq_id`.
pub fn unregister_irq_handler(irq_id: u32) {
    let idx = irq_id as usize;
    if idx < MAX_IRQS {
        IRQ_HANDLERS[idx].store(0, Ordering::Release);
    }
}

/// Registers a preemptive scheduler / tick callback invoked on every hardware timer tick.
pub fn register_timer_hook(hook: fn()) {
    TIMER_HOOK.store(hook as usize as u64, Ordering::Release);
}

/// Registers a scheduler callback invoked on cross-CPU `SGI_RESCHED` interrupts.
pub fn register_resched_hook(hook: fn()) {
    RESCHED_HOOK.store(hook as usize as u64, Ordering::Release);
}

/// Invokes the registered timer callback (shared by GICv3 and Apple AIC timer paths).
#[inline]
pub fn invoke_timer_hook() {
    let hook_addr = TIMER_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

/// Invokes the registered cross-CPU reschedule IPI callback (`SGI_RESCHED`).
#[inline]
pub fn invoke_resched_hook() {
    let hook_addr = RESCHED_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

/// Dispatches a registered IRQ handler for `irq_id`. Returns `true` if a handler was invoked.
#[inline]
pub fn dispatch_registered_irq(irq_id: u32) -> bool {
    let idx = irq_id as usize;
    if idx >= MAX_IRQS {
        return false;
    }
    let f_addr = IRQ_HANDLERS[idx].load(Ordering::Acquire);
    if f_addr != 0 {
        let handler: fn(u32) = unsafe { core::mem::transmute(f_addr as usize) };
        handler(irq_id);
        true
    } else {
        false
    }
}

/// Initializes GICv3 Distributor, CPU0 Redistributor, CPU Interface (`ICC_*_EL1`), PCIe INTx SPIs,
/// GICv3 ITS (when present), and arms the ARM Generic Virtual Timer (`CNTV`, PPI 27) at `tick_hz`.
#[cfg(target_os = "none")]
pub fn init_gicv3_and_timer(tick_hz: u32) -> u64 {
    let freq: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack)) };
    let freq = freq.max(1);
    let reload = (freq / (tick_hz.max(1) as u64)).max(1000);
    TIMER_FREQ_HZ.store(freq, Ordering::Release);
    TIMER_RELOAD.store(reload, Ordering::Release);

    unsafe {
        // 1. Enable GICv3 Distributor (ARE_NS | EnableGrp1NS | EnableGrp0)
        mmio_write32(GICD_BASE + 0x000, (1 << 4) | (1 << 1) | 1);

        // 2. Wake CPU0 Redistributor (clear ProcessorSleep, wait for ChildrenAsleep == 0)
        let waker = mmio_read32(GICR_BASE + 0x014);
        mmio_write32(GICR_BASE + 0x014, waker & !(1 << 1));
        for _ in 0..100_000u32 {
            if (mmio_read32(GICR_BASE + 0x014) & (1 << 2)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // 3. Configure SGIs (0..15) + PPI 27 (Virtual Timer) as Group 1 NS, priority 0x80, enabled
        let igroup = mmio_read32(GICR_SGI_BASE + 0x080);
        mmio_write32(GICR_SGI_BASE + 0x080, igroup | 0xFFFF | (1 << PPI_VTIMER));
        mmio_write32(GICR_SGI_BASE + 0x400, 0x8080_8080);
        mmio_write32(
            GICR_SGI_BASE + 0x400 + ((PPI_VTIMER / 4) as u64) * 4,
            0x8080_8080,
        );
        mmio_write32(GICR_SGI_BASE + 0x100, 0xFFFF | (1 << PPI_VTIMER));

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
        let now_cnt: u64;
        asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack));
        NEXT_TICK_CNT[0].store(now_cnt.saturating_add(reload), Ordering::Relaxed);
        asm!(
            "msr cntv_tval_el0, {reload}",
            "mov x9, #1",
            "msr cntv_ctl_el0, x9",
            "isb",
            reload = in(reg) reload,
            out("x9") _,
            options(nomem, nostack)
        );
    }
    GIC_ACTIVE.store(true, Ordering::Release);
    its::init_gicv3_its();
    freq / 1000
}

#[cfg(not(target_os = "none"))]
pub fn init_gicv3_and_timer(_tick_hz: u32) -> u64 {
    GIC_ACTIVE.store(true, Ordering::Release);
    62_500
}

/// Initializes a secondary AArch64 core's GICv3 Redistributor, LPI tables (when ITS is active),
/// `ICC_*_EL1` CPU interface, and `CNTV` virtual timer.
#[cfg(target_os = "none")]
pub fn init_secondary_cpu_gic_and_timer(cpu_id: u64) {
    if crate::apple::is_aic_active() || !GIC_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let gicr = GICR_BASE + cpu_id * GICR_STRIDE;
    let gicr_sgi = gicr + GICR_SGI_OFF;
    let reload = TIMER_RELOAD.load(Ordering::Acquire).max(1000);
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
        mmio_write32(gicr_sgi + 0x400 + ((PPI_VTIMER / 4) as u64) * 4, 0x8080_8080);
        mmio_write32(gicr_sgi + 0x100, 0xFFFF | (1 << PPI_VTIMER));

        asm!(
            "mrs x9, S3_0_C12_C12_5", "orr x9, x9, #1", "msr S3_0_C12_C12_5, x9", "isb",
            "mov x9, #0xFF", "msr S3_0_C4_C6_0, x9",
            "mov x9, #1", "msr S3_0_C12_C12_7, x9", "isb",
            out("x9") _, options(nomem, nostack)
        );
        let now_cnt: u64;
        asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack));
        NEXT_TICK_CNT[(cpu_id as usize).min(15)].store(now_cnt.saturating_add(reload), Ordering::Relaxed);
        asm!(
            "msr cntv_tval_el0, {reload}", "mov x9, #1", "msr cntv_ctl_el0, x9", "isb",
            reload = in(reg) reload, out("x9") _, options(nomem, nostack)
        );
    }
}

#[cfg(not(target_os = "none"))]
pub fn init_secondary_cpu_gic_and_timer(_cpu_id: u64) {}

/// Arms a sub-tick oneshot virtual timer interrupt `delta_ns` from now on the current CPU
/// without disturbing the 10 ms periodic `IRQ_TICKS` cadence.
#[inline]
pub fn arm_subtick_oneshot_ns(delta_ns: u64) {
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) && !crate::apple::is_aic_active() && delta_ns > 0 {
        let freq = TIMER_FREQ_HZ.load(Ordering::Relaxed).max(1);
        let reload = TIMER_RELOAD.load(Ordering::Relaxed).max(1000);
        let delta_cnt = (((delta_ns as u128).saturating_mul(freq as u128)) / 1_000_000_000u128)
            .clamp(1, reload as u128) as u64;
        let mpidr: u64;
        let now_cnt: u64;
        unsafe {
            asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
            asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack));
        }
        let cpu = (mpidr & 0xFF) as usize;
        let next_periodic = NEXT_TICK_CNT[cpu.min(15)].load(Ordering::Relaxed);
        if next_periodic == 0 || now_cnt.saturating_add(delta_cnt) < next_periodic {
            unsafe {
                asm!("msr cntv_tval_el0, {}; isb", in(reg) delta_cnt, options(nomem, nostack));
            }
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = delta_ns;
}

/// Broadcasts an ARM64 GICv3 SGI (`SGI_RESCHED`) to all other CPUs via `ICC_SGI1R_EL1`
/// (IRM = 1) so idle cores sleeping in `wfi` wake immediately on IRQ task wakeups.
#[inline]
pub fn send_resched_sgi() {
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) && !crate::apple::is_aic_active() {
        let sgi1r: u64 = (1u64 << 40) | ((SGI_RESCHED as u64) << 24);
        unsafe {
            asm!("dsb ishst; msr S3_0_C12_C11_5, {}; isb", in(reg) sgi1r, options(nomem, nostack));
        }
    }
}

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
    let iar: u64;
    unsafe {
        asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nomem, nostack)); // ICC_IAR1_EL1
    }
    let intid = (iar & 0x00FF_FFFF) as u32;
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
        let early_subtick = next_periodic != 0 && now_cnt.saturating_add(reload / 4) < next_periodic;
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
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
        invoke_timer_hook();
        return;
    }
    if intid == SGI_RESCHED {
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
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
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
        if hw_rc >= 2 {
            invoke_resched_hook();
        } else if reg_handled && hw_rc <= 0 {
            send_resched_sgi();
        }
    }
}

pub fn is_active() -> bool {
    GIC_ACTIVE.load(Ordering::Acquire)
}

pub fn irq_ticks() -> u64 {
    IRQ_TICKS.load(Ordering::Relaxed)
}
