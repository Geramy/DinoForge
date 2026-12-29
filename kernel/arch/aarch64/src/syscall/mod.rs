//! AArch64 `VBAR_EL1` exception/SVC dispatch, per-CPU EL0 entry/exit, and IRQ/AP forwarding.

mod asm;
mod fault;

pub use fault::{
    Aarch64FaultRecord, EC_DATA_ABORT_LOWER_EL, EC_FP_ASIMD_TRAP, EC_ILLEGAL_EXECUTION,
    EC_INST_ABORT_LOWER_EL, EC_PC_ALIGNMENT, EC_SP_ALIGNMENT, EC_SVC64, UserFaultTrampolineOut,
    UserPageFaultHook, dinoforge_aarch64_el0_sync_fault, dinoforge_aarch64_el1_fault,
    dinoforge_aarch64_user_fault, el1_fault_count, last_el1_fault, last_user_fault,
    lazy_simd_trap_count, register_lazy_simd_hook, register_user_page_fault_hook,
    user_fault_count,
};

#[cfg(target_os = "none")]
use core::arch::asm as arch_asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::SyscallHandler;
#[cfg(target_os = "none")]
use runtime_abi::syscall::SyscallNr;

/// POSIX `-EFAULT` exit code returned when EL0 faults cleanly back to EL1.
pub const EFAULT: isize = -14;

/// Sentinel `nr` matching `kernel_core::boot::KERNEL_FAULT_SENTINEL`.
pub const KERNEL_FAULT_SENTINEL: u64 = u64::MAX;
#[cfg(target_os = "none")]
pub const KERNEL_THREAD_LAUNCH_SENTINEL: u64 = u64::MAX - 1;
pub const KERNEL_IRQ_SENTINEL: u64 = u64::MAX - 2;
pub const KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL: u64 = u64::MAX - 3;
pub const KERNEL_AP_IDLE_SENTINEL: u64 = u64::MAX - 4;

pub const MAX_CPUS: usize = 64;

static SYSCALL_HANDLER: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static EL0_RETURN_OWNER_TID: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[cfg(target_os = "none")]
pub(super) fn query_pid_tid() -> (u32, u32) {
    if SYSCALL_HANDLER.load(Ordering::Acquire) == 0 {
        return (0, 0);
    }
    let pt = dinoforge_aarch64_syscall_trampoline(SyscallNr::GetPidTid as u64, 3, 0, 0, 0, 0, 0);
    if pt < 0 {
        return (0, 0);
    }
    let v = pt as u64;
    ((v >> 32) as u32, v as u32)
}

#[cfg(target_os = "none")]
#[inline]
fn current_cpu_index() -> usize {
    let mpidr: u64;
    unsafe { arch_asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
    (mpidr as usize & 0xFF) % MAX_CPUS
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_aarch64_syscall_trampoline(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    let f_addr = SYSCALL_HANDLER.load(Ordering::Acquire);
    if f_addr == 0 {
        return -38;
    }
    let handler: SyscallHandler = unsafe { core::mem::transmute(f_addr as usize) };
    handler(nr, a0, a1, a2, a3, a4, a5)
}

pub fn vector_table_addr() -> u64 {
    #[cfg(target_os = "none")]
    {
        asm::dinoforge_aarch64_vectors as *const () as u64
    }
    #[cfg(not(target_os = "none"))]
    {
        0
    }
}

pub fn install_vectors() {
    #[cfg(target_os = "none")]
    {
        let vbar = asm::dinoforge_aarch64_vectors as *const () as u64;
        unsafe {
            arch_asm!("msr vbar_el1, {}; isb", in(reg) vbar, options(nomem, nostack));
        }
    }
}

pub fn init(handler: SyscallHandler) {
    SYSCALL_HANDLER.store(handler as *const () as usize as u64, Ordering::Release);
    install_vectors();
}

/// Forwards a non-timer hardware IRQ vector (`SPI` / `LPI` / `AIC`) to the registered kernel handler.
/// Returns `> 0` if handled, and `>= 2` when the calling CPU needs immediate local reschedule.
#[inline]
pub fn dispatch_hw_irq_code(vec: u32) -> isize {
    if SYSCALL_HANDLER.load(Ordering::Acquire) != 0 {
        dinoforge_aarch64_syscall_trampoline(KERNEL_IRQ_SENTINEL, vec as u64, 0, 0, 0, 0, 0)
    } else {
        0
    }
}

/// Forwards a non-timer hardware IRQ vector (`SPI` / `LPI` / `AIC`) to the registered kernel handler.
/// Returns `true` if a registered handler/device recognized the IRQ.
#[inline]
pub fn dispatch_hw_irq(vec: u32) -> bool {
    dispatch_hw_irq_code(vec) > 0
}

/// Enters the kernel-core SMP secondary AP idle/preemption loop via [`SYSCALL_HANDLER`].
pub fn invoke_kernel_ap_idle(cpu_id: u64) -> ! {
    if SYSCALL_HANDLER.load(Ordering::Acquire) != 0 {
        let _ = dinoforge_aarch64_syscall_trampoline(KERNEL_AP_IDLE_SENTINEL, cpu_id, 0, 0, 0, 0, 0);
    }
    loop {
        #[cfg(target_os = "none")]
        unsafe {
            arch_asm!("wfi", options(nomem, nostack));
        }
        #[cfg(not(target_os = "none"))]
        core::hint::spin_loop();
    }
}

pub unsafe fn enter_el0(entry_va: u64, user_sp: u64) -> isize {
    #[cfg(target_os = "none")]
    unsafe {
        let cpu = current_cpu_index();
        let mut user_arg: u64 = 0;
        if SYSCALL_HANDLER.load(Ordering::Acquire) != 0 {
            let rc = dinoforge_aarch64_syscall_trampoline(
                KERNEL_THREAD_LAUNCH_SENTINEL,
                cpu as u64,
                &mut user_arg as *mut u64 as u64,
                0,
                0,
                0,
                0,
            );
            if rc != 1 {
                user_arg = 0;
            }
        }
        let ret_slot = &raw mut asm::EL0_RETURN[cpu];
        let saved = *ret_slot;
        let (pid, tid) = query_pid_tid();
        let owner_key = ((pid as u64) << 32) | (tid as u64);
        let prev_owner = EL0_RETURN_OWNER_TID[cpu].swap(owner_key, Ordering::AcqRel);
        let code = asm::dinoforge_aarch64_enter_el0(entry_va, user_sp, ret_slot, user_arg);
        *ret_slot = saved;
        EL0_RETURN_OWNER_TID[cpu].store(prev_owner, Ordering::Release);
        code
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (entry_va, user_sp);
        EFAULT
    }
}

pub fn exit_el0(exit_code: isize) -> ! {
    if SYSCALL_HANDLER.load(Ordering::Acquire) != 0 {
        let _ = dinoforge_aarch64_syscall_trampoline(
            KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL,
            exit_code as u64,
            0,
            0,
            0,
            0,
            0,
        );
    }
    #[cfg(target_os = "none")]
    unsafe {
        let cpu = current_cpu_index();
        let slot = *(&raw const asm::EL0_RETURN[cpu]);
        let owner = EL0_RETURN_OWNER_TID[cpu].load(Ordering::Acquire);
        let (pid, tid) = query_pid_tid();
        let cur_key = ((pid as u64) << 32) | (tid as u64);
        let owner_ok = (tid == 0 && owner == 0) || (tid != 0 && owner == cur_key);
        if slot.kernel_sp != 0 && slot.kernel_lr != 0 && owner_ok {
            asm::dinoforge_aarch64_exit_el0(exit_code, &raw const asm::EL0_RETURN[cpu]);
        }
        fault::log_arch_err(
            "[df-arch-err] exit_el0 blocked stale/migrated EL0_RETURN",
            pid,
            tid,
            cpu as u64,
            owner,
        );
        loop {
            arch_asm!("msr daifset, #0xf; wfi", options(nomem, nostack));
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = exit_code;
        loop {
            core::hint::spin_loop();
        }
    }
}
