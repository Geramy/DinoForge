//! ARM64 dynamic GICv2 / GICv3 + ARM Generic Virtual Timer (`CNTV` PPI 27) dispatcher
//! with shared SPI/PPI handler registration and timer/reschedule preemption hooks.

pub mod gicv2;
mod gicv3;
mod its;

pub use its::{GITS_TRANSLATER_PHYS, configure_its_msi, is_its_active};

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(target_os = "none")]
pub(super) const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
#[cfg(target_os = "none")]
pub(super) const GICR_BASE: u64 = HHDM_OFFSET + 0x080A_0000;

pub const PPI_VTIMER: u32 = 27;
pub const SGI_RESCHED: u32 = 1;
pub const MAX_IRQS: usize = 1020;
pub const DEFAULT_GICD_PHYS: u64 = 0x0800_0000;
pub const DEFAULT_GICR_PHYS: u64 = 0x080A_0000;

static GIC_IS_V2: AtomicBool = AtomicBool::new(false);
static GICD_PHYS: AtomicU64 = AtomicU64::new(DEFAULT_GICD_PHYS);
static GICC_OR_GICR_PHYS: AtomicU64 = AtomicU64::new(DEFAULT_GICR_PHYS);

pub(super) static IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
pub(super) static TIMER_RELOAD: AtomicU64 = AtomicU64::new(625_000);
#[cfg(target_os = "none")]
pub(super) static TIMER_FREQ_HZ: AtomicU64 = AtomicU64::new(62_500_000);
#[cfg(target_os = "none")]
pub(super) static NEXT_TICK_CNT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub(super) static GIC_ACTIVE: AtomicBool = AtomicBool::new(false);

static TIMER_HOOK: AtomicU64 = AtomicU64::new(0);
static RESCHED_HOOK: AtomicU64 = AtomicU64::new(0);
static IRQ_HANDLERS: [AtomicU64; MAX_IRQS] = [const { AtomicU64::new(0) }; MAX_IRQS];

/// Switches the AArch64 GIC backend into GICv2 (GIC-400) mode at physical `gicd_phys`/`gicc_phys`.
pub fn configure_gicv2(gicd_phys: u64, gicc_phys: u64) {
    GICD_PHYS.store(gicd_phys, Ordering::Release);
    GICC_OR_GICR_PHYS.store(gicc_phys, Ordering::Release);
    GIC_IS_V2.store(true, Ordering::Release);
}

/// Switches the AArch64 GIC backend into GICv3 mode at physical `gicd_phys`/`gicr_phys`.
pub fn configure_gicv3(gicd_phys: u64, gicr_phys: u64) {
    GICD_PHYS.store(gicd_phys, Ordering::Release);
    GICC_OR_GICR_PHYS.store(gicr_phys, Ordering::Release);
    GIC_IS_V2.store(false, Ordering::Release);
}

#[inline]
pub fn is_gicv2() -> bool {
    GIC_IS_V2.load(Ordering::Acquire)
}

#[inline]
pub fn gicd_phys() -> u64 {
    GICD_PHYS.load(Ordering::Acquire)
}

#[inline]
pub fn gicc_or_gicr_phys() -> u64 {
    GICC_OR_GICR_PHYS.load(Ordering::Acquire)
}

#[cfg(target_os = "none")]
#[inline]
pub(super) fn gicd_va() -> u64 {
    HHDM_OFFSET + GICD_PHYS.load(Ordering::Acquire)
}

#[cfg(target_os = "none")]
#[inline]
pub(super) fn gicc_or_gicr_va() -> u64 {
    HHDM_OFFSET + GICC_OR_GICR_PHYS.load(Ordering::Acquire)
}

#[cfg(target_os = "none")]
pub(super) fn init_cntv_timer_params(tick_hz: u32) -> (u64, u64) {
    let freq: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack)) };
    let freq = freq.max(1);
    let reload = (freq / (tick_hz.max(1) as u64)).max(1000);
    TIMER_FREQ_HZ.store(freq, Ordering::Release);
    TIMER_RELOAD.store(reload, Ordering::Release);
    (freq, reload)
}

#[cfg(target_os = "none")]
pub(super) unsafe fn arm_cntv_timer_for_cpu(cpu_id: u64, reload: u64) {
    let now_cnt: u64;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack)) };
    NEXT_TICK_CNT[(cpu_id as usize).min(15)]
        .store(now_cnt.saturating_add(reload), Ordering::Relaxed);
    unsafe {
        asm!(
            "msr cntv_tval_el0, {reload}", "mov x9, #1", "msr cntv_ctl_el0, x9", "isb",
            reload = in(reg) reload, out("x9") _, options(nomem, nostack)
        );
    }
}

#[cfg(target_os = "none")]
pub(super) fn rearm_cntv_on_vtimer_irq() {
    let reload = TIMER_RELOAD.load(Ordering::Relaxed).max(1000);
    let (mpidr, now_cnt): (u64, u64);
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
    unsafe { asm!("msr cntv_tval_el0, {}; isb", in(reg) next_tval, options(nomem, nostack)) };
}

pub fn enable_spi(irq_id: u32) {
    if is_gicv2() { gicv2::enable_spi_v2(irq_id); } else { gicv3::enable_spi_v3(irq_id); }
}

pub fn disable_spi(irq_id: u32) {
    if is_gicv2() { gicv2::disable_spi_v2(irq_id); } else { gicv3::disable_spi_v3(irq_id); }
}

pub fn register_irq_handler(irq_id: u32, handler: fn(u32)) {
    let idx = irq_id as usize;
    if idx < MAX_IRQS {
        IRQ_HANDLERS[idx].store(handler as *const () as usize as u64, Ordering::Release);
        enable_spi(irq_id);
    }
}

pub fn unregister_irq_handler(irq_id: u32) {
    let idx = irq_id as usize;
    if idx < MAX_IRQS {
        IRQ_HANDLERS[idx].store(0, Ordering::Release);
    }
}

pub fn register_timer_hook(hook: fn()) {
    TIMER_HOOK.store(hook as usize as u64, Ordering::Release);
}

pub fn register_resched_hook(hook: fn()) {
    RESCHED_HOOK.store(hook as usize as u64, Ordering::Release);
}

#[inline]
pub fn invoke_timer_hook() {
    let hook_addr = TIMER_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

#[inline]
pub fn invoke_resched_hook() {
    let hook_addr = RESCHED_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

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

/// Initializes the active GIC controller (GICv2 or GICv3) and arms the `CNTV` virtual timer.
pub fn init_gic_and_timer(tick_hz: u32) -> u64 {
    if is_gicv2() { gicv2::init_gicv2_and_timer(tick_hz) } else { gicv3::init_gicv3_and_timer(tick_hz) }
}

/// Backwards-compatible alias for [`init_gic_and_timer`].
pub fn init_gicv3_and_timer(tick_hz: u32) -> u64 {
    init_gic_and_timer(tick_hz)
}

/// Initializes a secondary AArch64 core's GIC interface (GICv2 or GICv3) and `CNTV` virtual timer.
pub fn init_secondary_cpu_gic_and_timer(cpu_id: u64) {
    if crate::apple::is_aic_active() || !GIC_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if is_gicv2() {
        gicv2::init_secondary_cpu_gicv2_and_timer(cpu_id);
    } else {
        gicv3::init_secondary_cpu_gicv3_and_timer(cpu_id);
    }
}

/// Arms a sub-tick oneshot virtual timer interrupt `delta_ns` from now on the current CPU.
#[inline]
pub fn arm_subtick_oneshot_ns(delta_ns: u64) {
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) && !crate::apple::is_aic_active() && delta_ns > 0 {
        let freq = TIMER_FREQ_HZ.load(Ordering::Relaxed).max(1);
        let reload = TIMER_RELOAD.load(Ordering::Relaxed).max(1000);
        let delta_cnt = (((delta_ns as u128).saturating_mul(freq as u128)) / 1_000_000_000u128)
            .clamp(1, reload as u128) as u64;
        let (mpidr, now_cnt): (u64, u64);
        unsafe {
            asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
            asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack));
        }
        let cpu = (mpidr & 0xFF) as usize;
        let next_periodic = NEXT_TICK_CNT[cpu.min(15)].load(Ordering::Relaxed);
        if next_periodic == 0 || now_cnt.saturating_add(delta_cnt) < next_periodic {
            unsafe { asm!("msr cntv_tval_el0, {}; isb", in(reg) delta_cnt, options(nomem, nostack)) };
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = delta_ns;
}

/// Broadcasts `SGI_RESCHED` to all other CPUs so idle cores wake immediately.
#[inline]
pub fn send_resched_sgi() {
    if crate::apple::is_aic_active() {
        return;
    }
    if is_gicv2() { gicv2::send_resched_sgi_v2(); } else { gicv3::send_resched_sgi_v3(); }
}

/// Dispatches an active IRQ on Apple AIC, GICv2, or GICv3.
#[cfg(target_os = "none")]
#[inline]
pub fn handle_irq() {
    if crate::apple::is_aic_active() {
        crate::apple::handle_aic_irq();
        return;
    }
    if !GIC_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if is_gicv2() { gicv2::handle_irq_v2(); } else { gicv3::handle_irq_v3(); }
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_irq_handler() {
    handle_irq();
}

pub fn is_active() -> bool {
    GIC_ACTIVE.load(Ordering::Acquire)
}

pub fn irq_ticks() -> u64 {
    IRQ_TICKS.load(Ordering::Relaxed)
}
