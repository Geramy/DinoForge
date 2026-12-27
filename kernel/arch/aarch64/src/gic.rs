//! ARM64 GICv3 + ARM Generic Virtual Timer (`CNTV` PPI 27) hardware IRQ driver
//! with shared SPI/PPI handler registration and timer preemption hook.

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(target_os = "none")]
const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
#[cfg(target_os = "none")]
const GICD_BASE: u64 = HHDM_OFFSET + 0x0800_0000;
#[cfg(target_os = "none")]
const GICR_BASE: u64 = HHDM_OFFSET + 0x080A_0000;
#[cfg(target_os = "none")]
const GICR_SGI_BASE: u64 = GICR_BASE + 0x0001_0000;
#[cfg(target_os = "none")]
const PPI_VTIMER: u32 = 27;

/// Maximum GICv3/AIC interrupt IDs supported by the static dispatch table (SGI 0..15, PPI 16..31, SPI 32..1019).
pub const MAX_IRQS: usize = 1020;

static IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static TIMER_RELOAD: AtomicU64 = AtomicU64::new(625_000);
static GIC_ACTIVE: AtomicBool = AtomicBool::new(false);

static TIMER_HOOK: AtomicU64 = AtomicU64::new(0);
static IRQ_HANDLERS: [AtomicU64; MAX_IRQS] = [const { AtomicU64::new(0) }; MAX_IRQS];

#[cfg(target_os = "none")]
#[inline]
unsafe fn mmio_read32(addr: u64) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn mmio_write32(addr: u64, val: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

/// Registers a hardware IRQ handler for `irq_id` (`0..1020`, covering SGIs, PPIs, SPIs, and AIC IRQs).
/// When GICv3 is active and `irq_id >= 32` (SPI), automatically configures and enables the SPI in GICD.
pub fn register_irq_handler(irq_id: u32, handler: fn(u32)) {
    let idx = irq_id as usize;
    if idx >= MAX_IRQS {
        return;
    }
    IRQ_HANDLERS[idx].store(handler as usize as u64, Ordering::Release);

    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) && irq_id >= 32 {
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
            // Enable SPI (GICD_ISENABLER)
            mmio_write32(GICD_BASE + 0x100 + word * 4, bit);
        }
    }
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

/// Invokes the registered timer callback (shared by GICv3 and Apple AIC timer paths).
#[inline]
pub fn invoke_timer_hook() {
    let hook_addr = TIMER_HOOK.load(Ordering::Acquire);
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

/// Initializes GICv3 Distributor, CPU0 Redistributor, CPU Interface (`ICC_*_EL1`), and arms the
/// ARM Generic Virtual Timer (`CNTV`, PPI 27) at `tick_hz`.
#[cfg(target_os = "none")]
pub fn init_gicv3_and_timer(tick_hz: u32) -> u64 {
    let freq: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack)) };
    let reload = (freq / (tick_hz.max(1) as u64)).max(1000);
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

        // 3. Configure PPI 27 (Virtual Timer) as Group 1 NS, priority 0x80, enabled
        let igroup = mmio_read32(GICR_SGI_BASE + 0x080);
        mmio_write32(GICR_SGI_BASE + 0x080, igroup | (1 << PPI_VTIMER));
        mmio_write32(
            GICR_SGI_BASE + 0x400 + ((PPI_VTIMER / 4) as u64) * 4,
            0x8080_8080,
        );
        mmio_write32(GICR_SGI_BASE + 0x100, 1 << PPI_VTIMER);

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
    freq / 1000
}

#[cfg(not(target_os = "none"))]
pub fn init_gicv3_and_timer(_tick_hz: u32) -> u64 {
    GIC_ACTIVE.store(true, Ordering::Release);
    62_500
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
        IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
        let reload = TIMER_RELOAD.load(Ordering::Relaxed);
        unsafe {
            asm!("msr cntv_tval_el0, {}", in(reg) reload, options(nomem, nostack));
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
        invoke_timer_hook();
        return;
    }
    if intid < 1020 {
        let _ = dispatch_registered_irq(intid);
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) iar, options(nomem, nostack)); // ICC_EOIR1_EL1
        }
    }
}

pub fn is_active() -> bool {
    GIC_ACTIVE.load(Ordering::Acquire)
}

pub fn irq_ticks() -> u64 {
    IRQ_TICKS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    static TEST_IRQ_SEEN: AtomicU32 = AtomicU32::new(0);
    static TEST_TICK_COUNT: AtomicU32 = AtomicU32::new(0);

    fn sample_irq_handler(id: u32) {
        TEST_IRQ_SEEN.store(id, Ordering::SeqCst);
    }

    fn sample_timer_hook() {
        TEST_TICK_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn register_and_dispatch_irq_and_timer_hook() {
        TEST_IRQ_SEEN.store(0, Ordering::SeqCst);
        register_irq_handler(48, sample_irq_handler);
        assert!(dispatch_registered_irq(48));
        assert_eq!(TEST_IRQ_SEEN.load(Ordering::SeqCst), 48);
        unregister_irq_handler(48);
        assert!(!dispatch_registered_irq(48));

        let before = TEST_TICK_COUNT.load(Ordering::SeqCst);
        register_timer_hook(sample_timer_hook);
        invoke_timer_hook();
        assert_eq!(TEST_TICK_COUNT.load(Ordering::SeqCst), before + 1);
    }
}
