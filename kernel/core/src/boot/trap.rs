use crate::sched;
use crate::state::{
    SCHEDULER, SYSCALL_STATE, UserFaultResolution, ap_scheduler_loop, handle_user_fault_ex,
    is_in_sched_user_thread, on_hardware_irq, take_cpu_thread_launch_kind,
};
use crate::syscall::syscall_dispatch;
use kernel_hal::{Arch, PlatformDevices};

pub use super::trap_prefault::prefault_syscall_args;

/// Sentinel `nr` passed by arch fault dispatchers (`x86_64/idt.rs`, `aarch64/syscall.rs`) into
/// the registered `SyscallHandler` to resolve Ring-3/EL0 page faults via `demand_elf` or
/// `FaultHandlerRegister` (`28`).
pub const KERNEL_FAULT_SENTINEL: u64 = u64::MAX;
/// Sentinel `nr` queried by arch `enter_userspace` to fetch `ThreadCreate` `arg` for the current CPU.
pub const KERNEL_THREAD_LAUNCH_SENTINEL: u64 = u64::MAX - 1;
/// Sentinel `nr` invoked by arch IRQ dispatchers (`gic.rs`, `x86_64/syscall.rs`) to drive NIC/wakeups.
pub const KERNEL_IRQ_SENTINEL: u64 = u64::MAX - 2;
/// Sentinel `nr` invoked by arch fatal user fault recovery when running inside a scheduled user thread.
pub const KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL: u64 = u64::MAX - 3;
/// Sentinel `nr` invoked by secondary APs to enter the kernel SMP scheduler idle loop.
pub const KERNEL_AP_IDLE_SENTINEL: u64 = u64::MAX - 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserFaultTrampolineOut {
    pub handler_va: u64,
    pub alt_stack_top: u64,
}

/// Unified kernel trap & syscall entry registered with `A::init_syscalls`.
///
/// - `nr == KERNEL_FAULT_SENTINEL`: resolves a Ring-3/EL0 page fault (`0` = demand-mapped,
///   `1` = user fault trampoline populated in `a3 as *mut UserFaultTrampolineOut`, `< 0` = terminate).
/// - `VmoProtect` (`109`), `MmapAnon` (`125`), `GetPidTid` (`122`), `KillSignal` (`123`): dispatched cleanly.
/// - All other syscalls: forwarded directly to `syscall_dispatch::<A, P>`.
pub extern "C" fn kernel_trap_and_syscall_entry<A: Arch, P: PlatformDevices>(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    if nr == KERNEL_FAULT_SENTINEL {
        let fault_va = a0;
        let fault_rip = a1;
        let is_write = (a2 & 1) != 0;
        let is_exec = (a2 & 2) != 0;
        let is_present = (a2 & 4) != 0;
        let is_illegal = (a2 & 8) != 0;
        let cpu_idx = (A::cpu_id().0 as usize) % sched::MAX_CORES;
        if a4 >= 4096 && a4 < crate::state::USER_VA_LIMIT {
            crate::mm::frame::set_fault_probe_va(cpu_idx, a4);
        } else {
            crate::mm::frame::set_fault_probe_va(cpu_idx, 0);
        }
        let res = match handle_user_fault_ex::<A, P>(
            fault_va, fault_rip, is_write, is_exec, is_present, is_illegal,
        ) {
            UserFaultResolution::DemandMapped => 0,
            UserFaultResolution::Trampoline {
                handler_va,
                alt_stack_top,
            } => {
                if a3 != 0 {
                    unsafe {
                        core::ptr::write_unaligned(
                            a3 as *mut UserFaultTrampolineOut,
                            UserFaultTrampolineOut {
                                handler_va,
                                alt_stack_top,
                            },
                        );
                    }
                }
                1
            }
            UserFaultResolution::Terminate { errno } => errno,
        };
        crate::mm::frame::set_fault_probe_va(cpu_idx, 0);
        return res;
    }
    if nr == KERNEL_THREAD_LAUNCH_SENTINEL {
        let cpu_id = a0 as usize;
        let (kind, arg) = take_cpu_thread_launch_kind(cpu_id);
        if kind != 0 {
            if a1 != 0 {
                unsafe {
                    core::ptr::write_unaligned(a1 as *mut u64, arg);
                }
            }
            return kind as isize;
        }
        return 0;
    }
    if nr == KERNEL_IRQ_SENTINEL {
        let now_ns = A::now_ns();
        let self_cpu = (A::cpu_id().0 as usize % sched::MAX_CORES) as u16;
        let rep = on_hardware_irq::<P>(a0 as u32, now_ns);
        let self_resched = crate::state::take_self_irq_resched(self_cpu);
        return if self_resched {
            2
        } else if rep.source.is_some() || rep.irq_tasks_woken > 0 || rep.net_port_tasks_woken > 0 {
            1
        } else {
            0
        };
    }
    if nr == KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL {
        let cpu = (A::cpu_id().0 as usize) % sched::MAX_CORES;
        if is_in_sched_user_thread(cpu) {
            let allow_sched_exit = {
                let sched = SCHEDULER.lock();
                sched.is_preemptive_mode()
                    && sched
                        .current_task(cpu as u16)
                        .and_then(|idx| sched.task(idx))
                        .is_some_and(|t| t.is_user_task && t.sync_spawn_depth == 0)
            };
            if allow_sched_exit {
                crate::syscall::proc::handle_task_exit::<A>(a0);
            }
        }
        return -1;
    }
    if nr == KERNEL_AP_IDLE_SENTINEL {
        ap_scheduler_loop::<A>(a0 as usize);
    }
    if SYSCALL_STATE.lock().active_pid == 1 {
        A::acknowledge_init_el0_syscall();
    }
    if !prefault_syscall_args::<A, P>(nr, a0, a1, a2, a3, a4, a5) {
        return runtime_abi::syscall::Errno::Fault as isize;
    }
    if nr == runtime_abi::syscall::SyscallNr::VmoProtect as u64 {
        return crate::syscall::mm::handle_vmo_protect::<A>(a0, a1, a2, a3);
    }
    if nr == runtime_abi::syscall::SyscallNr::GetPidTid as u64 {
        return crate::syscall::proc::handle_get_pid_tid::<A>(a0);
    }
    if nr == runtime_abi::syscall::SyscallNr::KillSignal as u64 {
        return crate::syscall::proc::handle_kill_signal::<A>(a0, a1, a2);
    }
    if nr == runtime_abi::syscall::SyscallNr::MmapAnon as u64 {
        return crate::syscall::mm::handle_mmap_anon::<A>(a0, a1, a2, a3, a4, a5);
    }
    syscall_dispatch::<A, P>(nr, a0, a1, a2, a3, a4, a5)
}
