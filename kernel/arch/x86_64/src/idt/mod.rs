//! x86_64 IDT initialization, XSAVE configuration, LAPIC timer/IRQ dispatch, and fault handling.

mod asm;
mod faults;

pub use asm::load_idt;
pub use faults::{
    EFAULT, EXCEPTION_DE, EXCEPTION_DF, EXCEPTION_GP, EXCEPTION_NM, EXCEPTION_PF, EXCEPTION_UD,
    ExceptionFrame, ExceptionSavedRegs, FaultRecord, KERNEL_FAULT_SENTINEL, UserFaultContext,
    UserFaultTrampolineOut, UserPageFaultHook, dinoforge_exception_dispatch, kernel_fault_count,
    last_fault, lazy_simd_trap_count, recover_user_fault, register_lazy_simd_hook,
    register_user_page_fault_hook, try_resolve_user_fault, user_fault_count,
};

use crate::{apic, paging};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use kernel_hal::PageTable;

pub const VECTOR_TIMER: u8 = 0x20;
pub const VECTOR_RESCHED_IPI: u8 = 0xFC;
pub const VECTOR_TLB_SHOOTDOWN: u8 = 0xFD;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

/// Runtime XSAVE save-mode selector checked by ISR, SYSCALL, and context-switch assembly stubs.
pub const XSAVE_MODE_NONE: u32 = 0;
pub const XSAVE_MODE_FXSAVE: u32 = 1;
pub const XSAVE_MODE_XSAVE: u32 = 2;

/// 64-byte-aligned XSAVE area covering x87 + SSE + AVX + AVX-512 (opmask + ZMM_Hi256 + Hi16_ZMM).
pub const XSAVE_AREA_SIZE: usize = 2688;

#[unsafe(no_mangle)]
pub static DINOFORGE_XSAVE_MODE: AtomicU32 = AtomicU32::new(XSAVE_MODE_NONE);
#[unsafe(no_mangle)]
pub static DINOFORGE_XCR0_LO: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
pub static DINOFORGE_XCR0_HI: AtomicU32 = AtomicU32::new(0);

static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static TIMER_HOOK: AtomicU64 = AtomicU64::new(0);
static RESCHED_HOOK: AtomicU64 = AtomicU64::new(0);
static IRQ_HANDLERS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
static SELF_RESCHED_PENDING: [AtomicBool; 64] = [const { AtomicBool::new(false) }; 64];

#[inline]
pub(crate) fn mark_pending_self_resched(cpu: usize) {
    SELF_RESCHED_PENDING[cpu % 64].store(true, Ordering::Release);
}

#[inline]
pub(crate) fn take_pending_self_resched(cpu: usize) -> bool {
    SELF_RESCHED_PENDING[cpu % 64].swap(false, Ordering::AcqRel)
}

/// Configures runtime XSAVE/FXSAVE mode and XCR0 feature bitmask used by all trap/syscall/context stubs.
pub fn configure_xsave(mode: u32, xcr0: u64) {
    DINOFORGE_XCR0_LO.store(xcr0 as u32, Ordering::Release);
    DINOFORGE_XCR0_HI.store((xcr0 >> 32) as u32, Ordering::Release);
    DINOFORGE_XSAVE_MODE.store(mode, Ordering::Release);
}

#[inline]
pub fn xsave_mode() -> u32 {
    DINOFORGE_XSAVE_MODE.load(Ordering::Acquire)
}

#[inline]
pub fn xsave_xcr0_mask() -> u64 {
    let lo = DINOFORGE_XCR0_LO.load(Ordering::Acquire) as u64;
    let hi = DINOFORGE_XCR0_HI.load(Ordering::Acquire) as u64;
    (hi << 32) | lo
}

/// Registers a device/MSI IRQ handler for vector `0x21..=0xFE` (or any vector slot `0..256`).
pub fn register_irq_handler(vector: u8, handler: fn(u8)) {
    IRQ_HANDLERS[vector as usize].store(handler as usize as u64, Ordering::Release);
}

/// Clears a previously registered IRQ handler for `vector`.
pub fn unregister_irq_handler(vector: u8) {
    IRQ_HANDLERS[vector as usize].store(0, Ordering::Release);
}

/// Registers a preemptive scheduler / tick callback invoked on every LAPIC timer interrupt.
pub fn register_timer_hook(hook: fn()) {
    TIMER_HOOK.store(hook as usize as u64, Ordering::Release);
}

/// Registers a scheduler callback invoked on cross-CPU `VECTOR_RESCHED_IPI` interrupts.
pub fn register_resched_hook(hook: fn()) {
    RESCHED_HOOK.store(hook as usize as u64, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_timer_isr() {
    let cpu = <crate::arch::X86_64Arch as kernel_hal::Arch>::cpu_id().0 as usize;
    let periodic_tick = apic::on_timer_isr_rearm(cpu);
    if periodic_tick && cpu == 0 {
        TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
    }
    apic::eoi();
    let hook_addr = TIMER_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_irq_dispatch(vector: u8) {
    if vector == VECTOR_RESCHED_IPI {
        apic::eoi();
    }
    let f_addr = IRQ_HANDLERS[vector as usize].load(Ordering::Acquire);
    if f_addr != 0 {
        let handler: fn(u8) = unsafe { core::mem::transmute(f_addr as usize) };
        handler(vector);
    }
    if vector != VECTOR_RESCHED_IPI {
        apic::eoi();
        let cpu = <crate::arch::X86_64Arch as kernel_hal::Arch>::cpu_id().0 as usize;
        if take_pending_self_resched(cpu) {
            resched_ipi_handler(VECTOR_RESCHED_IPI);
        }
    }
}

fn tlb_shootdown_ipi_handler(_vector: u8) {
    paging::X86_64PageTable::flush_all_local();
}

fn resched_ipi_handler(_vector: u8) {
    let hook_addr = RESCHED_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

pub fn init() {
    asm::populate_idt_gates();
    register_irq_handler(VECTOR_RESCHED_IPI, resched_ipi_handler);
    register_irq_handler(VECTOR_TLB_SHOOTDOWN, tlb_shootdown_ipi_handler);
    load_idt();
}

pub fn timer_ticks() -> u64 {
    TIMER_TICKS.load(Ordering::Relaxed)
}
