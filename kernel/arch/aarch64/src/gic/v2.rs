//! Tegra210 GIC-400 (GICv2) CPU interface and distributor access.

#[cfg(target_os = "none")]
use super::SGI_RESCHED;
use super::{GIC_ACTIVE, GICV2_ACTIVE};
use core::sync::atomic::Ordering;

#[cfg(target_os = "none")]
use super::{NEXT_TICK_CNT, PPI_VTIMER, TIMER_FREQ_HZ, TIMER_RELOAD};
#[cfg(target_os = "none")]
use crate::mmio::{mmio_read32, mmio_write32};
#[cfg(target_os = "none")]
use core::arch::asm;

#[cfg(target_os = "none")]
const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
#[cfg(target_os = "none")]
const GICD_BASE: u64 = HHDM_OFFSET + 0x5004_1000;
#[cfg(target_os = "none")]
const GICC_BASE: u64 = HHDM_OFFSET + 0x5004_2000;

#[cfg(target_os = "none")]
const GICD_CTLR: u64 = 0x000;
#[cfg(target_os = "none")]
const GICD_IGROUPR: u64 = 0x080;
#[cfg(target_os = "none")]
const GICD_ISENABLER: u64 = 0x100;
#[cfg(target_os = "none")]
const GICD_ICENABLER: u64 = 0x180;
#[cfg(target_os = "none")]
const GICD_IPRIORITYR: u64 = 0x400;
#[cfg(target_os = "none")]
const GICD_ITARGETSR: u64 = 0x800;
#[cfg(target_os = "none")]
const GICD_SGIR: u64 = 0xF00;
#[cfg(target_os = "none")]
const GICC_CTLR: u64 = 0x000;
#[cfg(target_os = "none")]
const GICC_PMR: u64 = 0x004;
#[cfg(target_os = "none")]
const GICC_BPR: u64 = 0x008;
#[cfg(target_os = "none")]
const GICC_IAR: u64 = 0x00C;
#[cfg(target_os = "none")]
const GICC_EOIR: u64 = 0x010;

#[cfg(target_os = "none")]
#[inline]
const fn spi_word_offset(irq_id: u32) -> u64 {
    ((irq_id / 32) as u64) * 4
}

#[cfg(target_os = "none")]
#[inline]
const fn spi_priority_offset(irq_id: u32) -> u64 {
    ((irq_id / 4) as u64) * 4
}

#[cfg(target_os = "none")]
#[inline]
const fn sgi_broadcast_value() -> u32 {
    (1 << 24) | SGI_RESCHED
}

#[cfg(target_os = "none")]
#[inline]
pub(super) const fn irq_id(iar: u32) -> u32 {
    iar & 0x3ff
}

#[cfg(target_os = "none")]
pub(super) fn init_and_timer(tick_hz: u32) -> u64 {
    let freq: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack)) };
    let freq = freq.max(1);
    let reload = (freq / (tick_hz.max(1) as u64)).max(1000);
    TIMER_FREQ_HZ.store(freq, Ordering::Release);
    TIMER_RELOAD.store(reload, Ordering::Release);

    configure_cpu_interface();
    unsafe {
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
    GICV2_ACTIVE.store(true, Ordering::Release);
    GIC_ACTIVE.store(true, Ordering::Release);
    freq / 1000
}

#[cfg(not(target_os = "none"))]
pub(super) fn init_and_timer(_tick_hz: u32) -> u64 {
    GICV2_ACTIVE.store(true, Ordering::Release);
    GIC_ACTIVE.store(true, Ordering::Release);
    62_500
}

#[cfg(target_os = "none")]
fn configure_cpu_interface() {
    unsafe {
        // SGI/PPI distributor registers are banked per CPU. Stage-1 set Group 1 globally.
        let banked = mmio_read32(GICD_BASE + GICD_IGROUPR);
        let enabled = (1 << SGI_RESCHED) | (1 << PPI_VTIMER);
        mmio_write32(GICD_BASE + GICD_IGROUPR, banked | enabled);
        for irq_id in [SGI_RESCHED, PPI_VTIMER] {
            let addr = GICD_BASE + GICD_IPRIORITYR + spi_priority_offset(irq_id);
            let shift = (irq_id % 4) * 8;
            let priority = mmio_read32(addr) & !(0xff << shift);
            mmio_write32(addr, priority | (0xa0 << shift));
        }
        mmio_write32(GICD_BASE + GICD_ISENABLER, enabled);
        mmio_write32(
            GICD_BASE + GICD_CTLR,
            mmio_read32(GICD_BASE + GICD_CTLR) | 0x3,
        );
        mmio_write32(GICC_BASE + GICC_PMR, 0xf0);
        mmio_write32(GICC_BASE + GICC_BPR, 0);
        mmio_write32(GICC_BASE + GICC_CTLR, 0x3);
        asm!("dsb sy; isb", options(nostack));
    }
}

#[cfg(target_os = "none")]
pub(super) fn init_secondary_cpu_and_timer(cpu_id: u64) {
    configure_cpu_interface();
    let reload = TIMER_RELOAD.load(Ordering::Acquire).max(1000);
    unsafe {
        let now_cnt: u64;
        asm!("mrs {}, cntvct_el0", out(reg) now_cnt, options(nomem, nostack));
        NEXT_TICK_CNT[(cpu_id as usize).min(15)]
            .store(now_cnt.saturating_add(reload), Ordering::Relaxed);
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
}

#[cfg(target_os = "none")]
pub(super) fn enable_spi(irq_id: u32) {
    let word = spi_word_offset(irq_id);
    let bit = 1u32 << (irq_id % 32);
    let byte_shift = (irq_id % 4) * 8;
    let field = spi_priority_offset(irq_id);
    unsafe {
        let group_addr = GICD_BASE + GICD_IGROUPR + word;
        mmio_write32(group_addr, mmio_read32(group_addr) | bit);
        let priority_addr = GICD_BASE + GICD_IPRIORITYR + field;
        let priority = mmio_read32(priority_addr) & !(0xff << byte_shift);
        mmio_write32(priority_addr, priority | (0xa0 << byte_shift));
        let target_addr = GICD_BASE + GICD_ITARGETSR + field;
        let target = mmio_read32(target_addr) & !(0xff << byte_shift);
        mmio_write32(target_addr, target | (1 << byte_shift));
        mmio_write32(GICD_BASE + GICD_ISENABLER + word, bit);
    }
}

#[cfg(target_os = "none")]
pub(super) fn disable_spi(irq_id: u32) {
    unsafe {
        mmio_write32(
            GICD_BASE + GICD_ICENABLER + spi_word_offset(irq_id),
            1u32 << (irq_id % 32),
        );
    }
}

#[cfg(target_os = "none")]
pub(super) fn send_resched_sgi() {
    unsafe {
        asm!("dsb ishst", options(nostack));
        mmio_write32(GICD_BASE + GICD_SGIR, sgi_broadcast_value());
    }
}

#[cfg(target_os = "none")]
pub(super) fn read_iar() -> u32 {
    unsafe { mmio_read32(GICC_BASE + GICC_IAR) }
}

#[cfg(target_os = "none")]
pub(super) fn write_eoir(iar: u32) {
    unsafe { mmio_write32(GICC_BASE + GICC_EOIR, iar) }
}
