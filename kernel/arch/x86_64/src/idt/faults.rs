//! x86_64 synchronous CPU exception dispatch, Ring-3 demand-paging/fault trampoline recovery,
//! and lazy `#NM` SIMD state activation.

use crate::syscall;
#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

pub const EXCEPTION_DE: u64 = 0;
pub const EXCEPTION_UD: u64 = 6;
pub const EXCEPTION_NM: u64 = 7;
pub const EXCEPTION_DF: u64 = 8;
pub const EXCEPTION_GP: u64 = 13;
pub const EXCEPTION_PF: u64 = 14;

/// Sentinel `nr` matching `kernel_core::boot::KERNEL_FAULT_SENTINEL`.
pub const KERNEL_FAULT_SENTINEL: u64 = u64::MAX;

/// POSIX `-EFAULT` exit code returned when Ring 3 faults cleanly back to the kernel.
pub const EFAULT: isize = -14;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UserFaultContext {
    pub fault_va: u64,
    pub fault_code: u64,
    pub pc: u64,
    pub sp: u64,
    pub lr: u64,
    pub _pad: u64,
}

/// Trampoline descriptor returned by `KERNEL_FAULT_SENTINEL` when `FaultHandlerRegister` (`28`)
/// catches an unmapped/protection/illegal fault.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserFaultTrampolineOut {
    pub handler_va: u64,
    pub alt_stack_top: u64,
}

/// Optional direct user page-fault hook (`(cr2, rip, flags_bits, out_trampoline) -> isize`),
/// primarily for deterministic unit testing (`0` = demand-mapped, `1` = trampoline, `< 0` = fault).
pub type UserPageFaultHook = fn(u64, u64, u64, &mut UserFaultTrampolineOut) -> isize;
static USER_PAGE_FAULT_HOOK: AtomicU64 = AtomicU64::new(0);

/// Registers a test/override hook for Ring-3 page fault resolution.
pub fn register_user_page_fault_hook(hook: Option<UserPageFaultHook>) {
    let addr = hook.map(|f| f as usize as u64).unwrap_or(0);
    USER_PAGE_FAULT_HOOK.store(addr, Ordering::Release);
}

unsafe extern "C" {
    fn dinoforge_rust_syscall_trampoline(
        nr: u64,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> isize;
}

static LAST_EXCEPTION: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_VECTOR: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_RIP: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_CR2: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_ERR_CODE: AtomicU64 = AtomicU64::new(0);
static USER_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static KERNEL_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static LAZY_SIMD_TRAP_COUNT: AtomicU64 = AtomicU64::new(0);
static LAZY_SIMD_HOOK: AtomicU64 = AtomicU64::new(0);

/// Registers an optional callback invoked when `#NM` (`vector 7`) lazily wakes SIMD state.
pub fn register_lazy_simd_hook(hook: Option<fn()>) {
    let addr = hook.map(|f| f as usize as u64).unwrap_or(0);
    LAZY_SIMD_HOOK.store(addr, Ordering::Release);
}

pub fn lazy_simd_trap_count() -> u64 {
    LAZY_SIMD_TRAP_COUNT.load(Ordering::Relaxed)
}

/// Diagnostic snapshot of the most recent CPU fault (Ring 3 or Ring 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultRecord {
    pub vector: u64,
    pub rip: u64,
    pub cr2: u64,
    pub err_code: u64,
}

#[repr(C)]
pub struct ExceptionFrame {
    pub vector: u64,
    pub err_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Caller-saved GPRs pushed in `isr_exception_common` directly below `ExceptionFrame`.
#[repr(C)]
pub struct ExceptionSavedRegs {
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
}

/// Returns diagnostic info for the most recent CPU exception/fault.
pub fn last_fault() -> FaultRecord {
    FaultRecord {
        vector: LAST_FAULT_VECTOR.load(Ordering::Acquire),
        rip: LAST_FAULT_RIP.load(Ordering::Acquire),
        cr2: LAST_FAULT_CR2.load(Ordering::Acquire),
        err_code: LAST_FAULT_ERR_CODE.load(Ordering::Acquire),
    }
}

pub fn user_fault_count() -> u64 {
    USER_FAULT_COUNT.load(Ordering::Relaxed)
}

pub fn kernel_fault_count() -> u64 {
    KERNEL_FAULT_COUNT.load(Ordering::Relaxed)
}

fn record_fault(vector: u64, rip: u64, cr2: u64, err_code: u64) {
    LAST_EXCEPTION.store(vector, Ordering::Relaxed);
    LAST_FAULT_VECTOR.store(vector, Ordering::Relaxed);
    LAST_FAULT_RIP.store(rip, Ordering::Relaxed);
    LAST_FAULT_CR2.store(cr2, Ordering::Relaxed);
    LAST_FAULT_ERR_CODE.store(err_code, Ordering::Release);
}

/// Records a Ring-3 fault and cleanly unwinds back to the kernel with `-EFAULT` instead of hanging.
pub fn recover_user_fault(vector: u64, rip: u64, cr2: u64, err_code: u64) -> ! {
    record_fault(vector, rip, cr2, err_code);
    USER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    syscall::exit_ring3_to_kernel(EFAULT)
}

#[inline]
fn read_cr2() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let cr2: u64;
        unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
        cr2
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[inline]
fn is_user_range_writable(start: u64, len: u64) -> bool {
    if start < 4096 || len == 0 {
        return false;
    }
    let Some(end) = start.checked_add(len - 1) else {
        return false;
    };
    if end >= 0x0000_8000_0000_0000 {
        return false;
    }
    #[cfg(target_os = "none")]
    {
        let pt = crate::paging::X86_64PageTable::from_active_cr3();
        let first_page = start & !0xFFF;
        let last_page = end & !0xFFF;
        let mut page = first_page;
        loop {
            if !pt.is_user_page_writable(kernel_hal::VirtAddr::new(page)) {
                return false;
            }
            if page == last_page {
                break;
            }
            page += 4096;
        }
        true
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = end;
        true
    }
}

#[inline]
fn fault_dispatch_call(
    cr2: u64,
    rip: u64,
    flags_bits: u64,
    tramp: &mut UserFaultTrampolineOut,
) -> isize {
    let hook_addr = USER_PAGE_FAULT_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: UserPageFaultHook = unsafe { core::mem::transmute(hook_addr as usize) };
        hook(cr2, rip, flags_bits, tramp)
    } else {
        unsafe {
            dinoforge_rust_syscall_trampoline(
                KERNEL_FAULT_SENTINEL,
                cr2,
                rip,
                flags_bits,
                tramp as *mut UserFaultTrampolineOut as u64,
                0,
                0,
            )
        }
    }
}

/// Attempts to resolve a Ring-3 `#PF`, `#UD`, `#GP`, or `#DE` via `USER_PAGE_FAULT_HOOK` or the
/// kernel's `KERNEL_FAULT_SENTINEL` dispatcher (`demand_elf` / `FaultHandlerRegister` trampoline).
///
/// Returns `true` if `frame`/`regs` were updated to resume execution cleanly in Ring 3 (`iretq`);
/// returns `false` if the fault is fatal to the user process (caller invokes `recover_user_fault`).
pub fn try_resolve_user_fault(
    frame: &mut ExceptionFrame,
    regs: &mut ExceptionSavedRegs,
    cr2: u64,
) -> bool {
    let is_illegal = matches!(frame.vector, EXCEPTION_UD | EXCEPTION_GP | EXCEPTION_DE);
    let is_write = !is_illegal && (frame.err_code & (1 << 1)) != 0;
    let is_exec = !is_illegal && (frame.err_code & (1 << 4)) != 0;
    let is_present = !is_illegal && (frame.err_code & (1 << 0)) != 0;
    let flags_bits = (is_write as u64)
        | ((is_exec as u64) << 1)
        | ((is_present as u64) << 2)
        | ((is_illegal as u64) << 3);

    let mut tramp = UserFaultTrampolineOut::default();
    let rc = fault_dispatch_call(cr2, frame.rip, flags_bits, &mut tramp);

    if rc == 0 {
        return true;
    }
    if rc == 1 && tramp.handler_va != 0 {
        let orig_rip = frame.rip;
        let orig_rsp = frame.rsp;
        let ctx_size = core::mem::size_of::<UserFaultContext>() as u64;
        let stack_base = if tramp.alt_stack_top != 0 {
            tramp.alt_stack_top
        } else {
            orig_rsp
        } & !15;
        let ctx_ptr = stack_base.saturating_sub(ctx_size);
        let new_rsp = ctx_ptr.saturating_sub(8);
        let mut writable = stack_base >= 4096 + ctx_size + 8
            && stack_base <= 0x0000_8000_0000_0000
            && is_user_range_writable(new_rsp, ctx_size + 8);
        if !writable
            && tramp.alt_stack_top != 0
            && stack_base >= 4096 + ctx_size + 8
            && stack_base <= 0x0000_8000_0000_0000
        {
            let mut dummy = UserFaultTrampolineOut::default();
            let _ = fault_dispatch_call(new_rsp, orig_rip, 1, &mut dummy);
            let ctx_first = ctx_ptr;
            if (ctx_first & !0xFFF) != (new_rsp & !0xFFF) {
                let _ = fault_dispatch_call(ctx_first, orig_rip, 1, &mut dummy);
            }
            let end_va = ctx_ptr + ctx_size - 1;
            if (end_va & !0xFFF) != (ctx_first & !0xFFF) {
                let _ = fault_dispatch_call(end_va, orig_rip, 1, &mut dummy);
            }
            writable = is_user_range_writable(new_rsp, ctx_size + 8);
        }
        if !writable {
            return false;
        }
        unsafe {
            core::ptr::write(
                ctx_ptr as *mut UserFaultContext,
                UserFaultContext {
                    fault_va: cr2,
                    fault_code: frame.err_code,
                    pc: orig_rip,
                    sp: orig_rsp,
                    lr: 0,
                    _pad: 0,
                },
            );
        }
        regs.rdi = cr2;
        regs.rsi = frame.err_code;
        regs.rdx = orig_rip;
        regs.rcx = ctx_ptr;
        frame.rip = tramp.handler_va;
        frame.rsp = new_rsp;
        return true;
    }
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_exception_dispatch(
    frame: &mut ExceptionFrame,
    regs: &mut ExceptionSavedRegs,
) {
    let cr2 = if frame.vector == EXCEPTION_PF {
        read_cr2()
    } else {
        0
    };
    let from_ring3 = (frame.cs & 3) == 3;
    if from_ring3 {
        if frame.vector == EXCEPTION_NM {
            crate::cpu::disarm_lazy_simd_trap();
            LAZY_SIMD_TRAP_COUNT.fetch_add(1, Ordering::Relaxed);
            let hook_addr = LAZY_SIMD_HOOK.load(Ordering::Acquire);
            if hook_addr != 0 {
                let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
                hook();
            }
            return;
        }
        if matches!(
            frame.vector,
            EXCEPTION_PF | EXCEPTION_UD | EXCEPTION_GP | EXCEPTION_DE
        ) && try_resolve_user_fault(frame, regs, cr2)
        {
            return;
        }
        recover_user_fault(frame.vector, frame.rip, cr2, frame.err_code);
    }

    // Kernel-mode fault (#PF, #GP, #UD, #DE, #DF, etc.): record diagnostics and halt safely.
    record_fault(frame.vector, frame.rip, cr2, frame.err_code);
    KERNEL_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    loop {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
        #[cfg(not(target_arch = "x86_64"))]
        core::hint::spin_loop();
    }
}
