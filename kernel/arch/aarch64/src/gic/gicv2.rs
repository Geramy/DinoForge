//! ARM64 GICv2 (GIC-400) Distributor (`GICD`) & MMIO CPU Interface (`GICC`) driver.
//!
//! Uses single-register ISV-safe 32-bit MMIO (`mmio_read32`/`mmio_write32`) at
//! `HHDM_OFFSET + gicd_phys` / `HHDM_OFFSET + gicc_phys` and never executes GICv3
//! `ICC_*_EL1` system register instructions.

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::Ordering;

use crate::mmio::{mmio_read32, mmio_write32};

use super::{GIC_ACTIVE, MAX_IRQS, PPI_VTIMER, SGI_RESCHED};

pub const GICD_CTLR: u64 = 0x000;
pub const GICD_ISENABLER: u64 = 0x100;
pub const GICD_ICENABLER: u64 = 0x180;
pub const GICD_IPRIORITYR: u64 = 0x400;
pub const GICD_ITARGETSR: u64 = 0x800;
pub const GICD_SGIR: u64 = 0xF00;

pub const GICC_CTLR: u64 = 0x000;
pub const GICC_PMR: u64 = 0x004;
pub const GICC_BPR: u64 = 0x008;
pub const GICC_IAR: u64 = 0x00C;
pub const GICC_EOIR: u64 = 0x010;
pub const GICC_AIAR: u64 = 0x020;
pub const GICC_AEOIR: u64 = 0x024;

pub const GICV2_DEFAULT_PRIO: u32 = 0x80;
const GICV2_PRIO_QUAD: u32 = 0x8080_8080;

/// Programs GICv2 Distributor + CPU Interface MMIO registers for BSP boot.
///
/// # Safety
/// `gicd_base` and `gicc_base` must be mapped, 4-byte aligned GICv2 MMIO (or mock) regions.
pub unsafe fn init_gicv2_mmio_at(gicd_base: u64, gicc_base: u64) {
    unsafe {
        // Enable Distributor (EnableGrp0 | EnableGrp1; bit 0 enables NS Group 1 in NS EL1).
        mmio_write32(gicd_base + GICD_CTLR, 0x3);
        init_secondary_gicv2_mmio_at(gicd_base, gicc_base);
    }
}

/// Programs a CPU's banked GICv2 SGI/PPI registers and local `GICC` CPU interface.
///
/// # Safety
/// `gicd_base` and `gicc_base` must be mapped, 4-byte aligned GICv2 MMIO (or mock) regions.
pub unsafe fn init_secondary_gicv2_mmio_at(gicd_base: u64, gicc_base: u64) {
    unsafe {
        for reg_idx in 0..8u64 {
            mmio_write32(gicd_base + GICD_IPRIORITYR + reg_idx * 4, GICV2_PRIO_QUAD);
        }
        mmio_write32(gicd_base + GICD_ISENABLER, 0xFFFF | (1u32 << PPI_VTIMER));
        mmio_write32(gicc_base + GICC_PMR, 0xFF);
        mmio_write32(gicc_base + GICC_BPR, 0x0);
        mmio_write32(gicc_base + GICC_CTLR, 0x3);
    }
    #[cfg(target_os = "none")]
    unsafe {
        asm!("dsb sy; isb", options(nostack, preserves_flags));
    }
}

/// Configures priority (`0x80`), CPU0 target (`0x01`), and enables SPI `irq_id` (`32..1020`).
///
/// # Safety
/// `gicd_base` must be a mapped, 4-byte aligned GICv2 Distributor MMIO (or mock) region.
pub unsafe fn enable_spi_v2_at(gicd_base: u64, irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    let word = (irq_id / 32) as u64;
    let bit = 1u32 << (irq_id % 32);
    let byte_reg = ((irq_id / 4) as u64) * 4;
    let shift = (irq_id % 4) * 8;
    let mask = !(0xFFu32 << shift);
    unsafe {
        let prio_addr = gicd_base + GICD_IPRIORITYR + byte_reg;
        let prio = mmio_read32(prio_addr) & mask;
        mmio_write32(prio_addr, prio | (GICV2_DEFAULT_PRIO << shift));

        let tgt_addr = gicd_base + GICD_ITARGETSR + byte_reg;
        let tgt = mmio_read32(tgt_addr) & mask;
        mmio_write32(tgt_addr, tgt | (0x01u32 << shift));

        mmio_write32(gicd_base + GICD_ISENABLER + word * 4, bit);
    }
}

/// Masks SPI `irq_id` (`32..1020`) in the GICv2 Distributor via `GICD_ICENABLER`.
///
/// # Safety
/// `gicd_base` must be a mapped, 4-byte aligned GICv2 Distributor MMIO (or mock) region.
pub unsafe fn disable_spi_v2_at(gicd_base: u64, irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    let word = (irq_id / 32) as u64;
    let bit = 1u32 << (irq_id % 32);
    unsafe {
        mmio_write32(gicd_base + GICD_ICENABLER + word * 4, bit);
    }
}

/// Broadcasts `SGI_RESCHED` to all CPUs other than self (`TargetListFilter = 0b01`) via `GICD_SGIR`.
///
/// # Safety
/// `gicd_base` must be a mapped, 4-byte aligned GICv2 Distributor MMIO (or mock) region.
pub unsafe fn send_resched_sgi_v2_at(gicd_base: u64) {
    #[cfg(target_os = "none")]
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
    }
    unsafe {
        mmio_write32(gicd_base + GICD_SGIR, (1u32 << 24) | (SGI_RESCHED & 0xF));
    }
}

#[cfg(target_os = "none")]
pub(super) fn init_gicv2_and_timer(tick_hz: u32) -> u64 {
    let (freq, reload) = super::init_cntv_timer_params(tick_hz);
    unsafe {
        init_gicv2_mmio_at(super::gicd_va(), super::gicc_or_gicr_va());
        super::arm_cntv_timer_for_cpu(0, reload);
    }
    GIC_ACTIVE.store(true, Ordering::Release);
    freq / 1000
}

#[cfg(not(target_os = "none"))]
pub(super) fn init_gicv2_and_timer(_tick_hz: u32) -> u64 {
    GIC_ACTIVE.store(true, Ordering::Release);
    19_200
}

#[cfg(target_os = "none")]
pub(super) fn init_secondary_cpu_gicv2_and_timer(cpu_id: u64) {
    let reload = super::TIMER_RELOAD.load(Ordering::Acquire).max(1000);
    unsafe {
        init_secondary_gicv2_mmio_at(super::gicd_va(), super::gicc_or_gicr_va());
        super::arm_cntv_timer_for_cpu(cpu_id, reload);
    }
}

#[cfg(not(target_os = "none"))]
pub(super) fn init_secondary_cpu_gicv2_and_timer(_cpu_id: u64) {}

pub(super) fn enable_spi_v2(irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        unsafe { enable_spi_v2_at(super::gicd_va(), irq_id) };
    }
}

pub(super) fn disable_spi_v2(irq_id: u32) {
    if irq_id < 32 || (irq_id as usize) >= MAX_IRQS {
        return;
    }
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        unsafe { disable_spi_v2_at(super::gicd_va(), irq_id) };
    }
}

#[inline]
pub(super) fn send_resched_sgi_v2() {
    #[cfg(target_os = "none")]
    if GIC_ACTIVE.load(Ordering::Acquire) {
        unsafe { send_resched_sgi_v2_at(super::gicd_va()) };
    }
}

/// Acknowledges, dispatches, and EOIs an incoming GICv2 IRQ via MMIO `GICC_IAR`/`GICC_EOIR`.
#[cfg(target_os = "none")]
pub(super) fn handle_irq_v2() {
    let gicc = super::gicc_or_gicr_va();
    let iar = unsafe { mmio_read32(gicc + GICC_IAR) };
    let mut irq_id = iar & 0x3FF;
    let mut eoir_off = GICC_EOIR;
    let mut eoi_val = iar;

    if irq_id == 1022 {
        let aiar = unsafe { mmio_read32(gicc + GICC_AIAR) };
        irq_id = aiar & 0x3FF;
        eoir_off = GICC_AEOIR;
        eoi_val = aiar;
    }
    if irq_id >= 1020 {
        return;
    }

    if irq_id == PPI_VTIMER {
        super::rearm_cntv_on_vtimer_irq();
        unsafe {
            mmio_write32(gicc + eoir_off, eoi_val);
            asm!("dsb sy", options(nostack, preserves_flags));
        }
        super::invoke_timer_hook();
        return;
    }

    if irq_id == SGI_RESCHED {
        unsafe {
            mmio_write32(gicc + eoir_off, eoi_val);
            asm!("dsb sy", options(nostack, preserves_flags));
        }
        super::invoke_resched_hook();
        return;
    }

    let reg_handled = super::dispatch_registered_irq(irq_id);
    let hw_rc = crate::syscall::dispatch_hw_irq_code(irq_id);
    let handled = reg_handled || hw_rc > 0;
    if !handled && irq_id >= 32 {
        disable_spi_v2(irq_id);
    }
    unsafe {
        mmio_write32(gicc + eoir_off, eoi_val);
        asm!("dsb sy", options(nostack, preserves_flags));
    }
    if hw_rc >= 2 {
        super::invoke_resched_hook();
    } else if reg_handled && hw_rc <= 0 {
        send_resched_sgi_v2();
    }
}
