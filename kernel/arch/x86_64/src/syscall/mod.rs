//! x86_64 per-CPU `SYSCALL`/`SYSRETQ` initialization and Ring-3 entry/exit control flow.

mod asm;

use asm::PerCpuSyscallState;
#[cfg(target_arch = "x86_64")]
use asm::{
    dinoforge_enter_ring3, dinoforge_enter_ring3_sched, dinoforge_exit_ring3_to_kernel,
    dinoforge_syscall_entry,
};
use crate::{gdt, idt};
#[cfg(target_arch = "x86_64")]
use core::arch::asm as arch_asm;
use core::sync::atomic::{AtomicU64, Ordering};

const IA32_EFER_MSR: u32 = 0xC000_0080;
const IA32_STAR_MSR: u32 = 0xC000_0081;
const IA32_LSTAR_MSR: u32 = 0xC000_0082;
const IA32_FMASK_MSR: u32 = 0xC000_0084;
const IA32_GS_BASE_MSR: u32 = 0xC000_0101;
const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

#[cfg(target_arch = "x86_64")]
const KERNEL_FAULT_SENTINEL: u64 = u64::MAX;
#[cfg(target_arch = "x86_64")]
const KERNEL_THREAD_LAUNCH_SENTINEL: u64 = u64::MAX - 1;
const KERNEL_IRQ_SENTINEL: u64 = u64::MAX - 2;
const KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL: u64 = u64::MAX - 3;
const KERNEL_AP_IDLE_SENTINEL: u64 = u64::MAX - 4;

pub type SyscallHandlerFn = extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> isize;

#[repr(align(16))]
#[derive(Clone, Copy)]
struct SyscallStack([u8; SYSCALL_STACK_SIZE]);

const SYSCALL_STACK_SIZE: usize = 65536;
const MAX_CPUS: usize = gdt::MAX_CPUS;
const MAX_RING3_DEPTH: usize = 4;
static mut SYSCALL_STACKS: [[SyscallStack; MAX_RING3_DEPTH]; MAX_CPUS] =
    [[SyscallStack([0; SYSCALL_STACK_SIZE]); MAX_RING3_DEPTH]; MAX_CPUS];
static mut RING3_DEPTH: [usize; MAX_CPUS] = [0; MAX_CPUS];
static mut PER_CPU: [PerCpuSyscallState; MAX_CPUS] = [PerCpuSyscallState::empty(); MAX_CPUS];

static SYSCALL_HANDLER: AtomicU64 = AtomicU64::new(0);

#[inline]
fn current_cpu_index() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let ebx: u32;
        unsafe {
            arch_asm!(
                "push rbx",
                "cpuid",
                "mov esi, ebx",
                "pop rbx",
                inout("eax") 1u32 => _,
                out("esi") ebx,
                out("ecx") _,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        ((ebx >> 24) as usize) % MAX_CPUS
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_rust_syscall_trampoline(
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
        return -38; // ENOSYS
    }
    let handler: SyscallHandlerFn = unsafe { core::mem::transmute(f_addr as usize) };
    handler(nr, a0, a1, a2, a3, a4, a5)
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        arch_asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn rdmsr(_msr: u32) -> u64 {
    0
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe {
        arch_asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn wrmsr(_msr: u32, _val: u64) {}

fn x86_irq_forwarder(vec: u8) {
    let rc = dinoforge_rust_syscall_trampoline(KERNEL_IRQ_SENTINEL, vec as u64, 0, 0, 0, 0, 0);
    if rc >= 2 {
        idt::mark_pending_self_resched(current_cpu_index());
    }
}

/// Returns the aligned top of CPU `cpu_id`'s root syscall/trap stack (`SYSCALL_STACKS[cpu][0]`).
pub fn cpu_syscall_stack_top(cpu_id: usize) -> u64 {
    let idx = cpu_id % MAX_CPUS;
    unsafe {
        ((&raw const SYSCALL_STACKS[idx][0].0 as *const u8 as u64) + SYSCALL_STACK_SIZE as u64)
            & !15
    }
}

/// Returns the active per-CPU kernel stack top (`PER_CPU[cpu].kernel_rsp`), falling back to
/// `SYSCALL_STACKS[cpu][0]` top when uninitialized.
pub fn get_cpu_kernel_stack(cpu_id: usize) -> u64 {
    let idx = cpu_id % MAX_CPUS;
    let ksp = unsafe { (*(&raw const PER_CPU[idx])).kernel_rsp };
    if ksp != 0 {
        ksp
    } else {
        cpu_syscall_stack_top(idx)
    }
}

/// Updates `PER_CPU[cpu].kernel_rsp` and `TSS.rsp[0]` for `cpu_id`.
pub fn set_cpu_kernel_stack(cpu_id: usize, rsp0: u64) {
    let idx = cpu_id % MAX_CPUS;
    let aligned = rsp0 & !15;
    unsafe {
        (*(&raw mut PER_CPU[idx])).kernel_rsp = aligned;
        gdt::set_kernel_rsp0_for_cpu(idx, aligned);
        wrmsr(IA32_KERNEL_GS_BASE_MSR, (&raw const PER_CPU[idx]) as u64);
    }
}

/// Initializes SYSCALL/SYSRET MSRs and per-CPU trap state on `cpu_id`.
pub fn init_cpu(cpu_id: usize) {
    let idx = cpu_id % MAX_CPUS;
    unsafe {
        let kstack_top =
            ((&raw const SYSCALL_STACKS[idx][0].0 as *const u8 as u64) + SYSCALL_STACK_SIZE as u64)
                & !15;
        (*(&raw mut PER_CPU[idx])).kernel_rsp = kstack_top;
        gdt::set_kernel_rsp0_for_cpu(idx, kstack_top);

        wrmsr(IA32_GS_BASE_MSR, 0);
        wrmsr(IA32_KERNEL_GS_BASE_MSR, (&raw const PER_CPU[idx]) as u64);

        let efer = rdmsr(IA32_EFER_MSR);
        wrmsr(IA32_EFER_MSR, efer | 1);

        let star: u64 = ((0x10u64) << 48) | ((gdt::KERNEL_CS as u64) << 32);
        wrmsr(IA32_STAR_MSR, star);
        #[cfg(target_arch = "x86_64")]
        wrmsr(IA32_LSTAR_MSR, dinoforge_syscall_entry as *const () as u64);
        #[cfg(not(target_arch = "x86_64"))]
        let _ = IA32_LSTAR_MSR;
        wrmsr(IA32_FMASK_MSR, 0x200);
    }
}

pub fn init(handler: SyscallHandlerFn) {
    SYSCALL_HANDLER.store(handler as usize as u64, Ordering::Release);
    init_cpu(current_cpu_index());
    for vec in 0x40u8..=0xEFu8 {
        idt::register_irq_handler(vec, x86_irq_forwarder);
    }
}

/// Enters the kernel SMP idle/scheduler loop on a secondary AP via `KERNEL_AP_IDLE_SENTINEL`.
pub fn invoke_kernel_ap_idle(cpu_id: u64) -> ! {
    let _ = dinoforge_rust_syscall_trampoline(KERNEL_AP_IDLE_SENTINEL, cpu_id, 0, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

/// Drops into Ring 3 (`CPL=3`) at `user_rip` with `user_rsp` and returns cleanly when Ring 3 calls
/// `exit_ring3_to_kernel(code)`. Supports per-CPU nested `TaskSpawn` and scheduled user threads.
pub unsafe fn enter_ring3(user_rip: u64, user_rsp: u64) -> isize {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let cpu = current_cpu_index();
        let mut launch_arg: u64 = 0;
        let launch_kind = dinoforge_rust_syscall_trampoline(
            KERNEL_THREAD_LAUNCH_SENTINEL,
            cpu as u64,
            (&raw mut launch_arg) as u64,
            0,
            0,
            0,
            0,
        );
        let is_sched_task = launch_kind > 0;
        let is_pthread = launch_kind == 1;

        let depth = RING3_DEPTH[cpu];
        if !is_sched_task && depth >= MAX_RING3_DEPTH {
            return -12; // ENOMEM
        }

        let slot = &raw mut PER_CPU[cpu];
        let saved_kernel_rsp = (*slot).kernel_rsp;
        let saved_user_rsp = (*slot).saved_user_rsp;
        let saved_return_rsp = (*slot).return_rsp;
        let saved_return_rip = (*slot).return_rip;

        let mut target_user_rsp = user_rsp;
        if is_pthread {
            if (target_user_rsp & 15) == 0 && target_user_rsp >= 0x1000 {
                use kernel_hal::{PageTable as HalPageTable, VirtAddr as HalVirtAddr};
                let ret_slot_va = target_user_rsp - 8;
                let active_pt = crate::paging::X86_64PageTable::from_active_cr3();
                let mut writable = active_pt.translate(HalVirtAddr::new(ret_slot_va)).is_some();
                if !writable {
                    let mut dummy = idt::UserFaultTrampolineOut::default();
                    let rc = dinoforge_rust_syscall_trampoline(
                        KERNEL_FAULT_SENTINEL,
                        ret_slot_va,
                        user_rip,
                        1,
                        (&raw mut dummy) as u64,
                        0,
                        0,
                    );
                    writable = rc == 0
                        && active_pt.translate(HalVirtAddr::new(ret_slot_va)).is_some();
                }
                if !writable {
                    return -14; // EFAULT
                }
                target_user_rsp = ret_slot_va;
                core::ptr::write_unaligned(target_user_rsp as *mut u64, 0);
            }
        } else if !is_sched_task {
            let next_kstack = ((&raw const SYSCALL_STACKS[cpu][depth].0 as *const u8 as u64)
                + SYSCALL_STACK_SIZE as u64)
                & !15;
            (*slot).kernel_rsp = next_kstack;
            gdt::set_kernel_rsp0_for_cpu(cpu, next_kstack);
            RING3_DEPTH[cpu] = depth + 1;
        }

        wrmsr(IA32_KERNEL_GS_BASE_MSR, slot as u64);
        let code = if is_sched_task {
            dinoforge_enter_ring3_sched(user_rip, target_user_rsp, launch_arg)
        } else {
            dinoforge_enter_ring3(user_rip, target_user_rsp, slot, launch_arg)
        };

        if !is_sched_task {
            RING3_DEPTH[cpu] = depth;
            gdt::set_kernel_rsp0_for_cpu(cpu, saved_kernel_rsp);
        }
        (*slot).kernel_rsp = saved_kernel_rsp;
        (*slot).saved_user_rsp = saved_user_rsp;
        (*slot).return_rsp = saved_return_rsp;
        (*slot).return_rip = saved_return_rip;
        code
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (user_rip, user_rsp, unsafe { RING3_DEPTH[0] }, unsafe { PER_CPU[0] });
        -14
    }
}

/// Called from `SyscallNr::TaskExit` or fatal fault recovery to exit the current Ring-3 task cleanly.
pub fn exit_ring3_to_kernel(exit_code: isize) -> ! {
    let _ = dinoforge_rust_syscall_trampoline(
        KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL,
        exit_code as u64,
        0,
        0,
        0,
        0,
        0,
    );
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let cpu = current_cpu_index();
        let slot = &raw const PER_CPU[cpu];
        wrmsr(IA32_GS_BASE_MSR, 0);
        wrmsr(IA32_KERNEL_GS_BASE_MSR, slot as u64);
        dinoforge_exit_ring3_to_kernel(exit_code, slot)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = exit_code;
        loop {
            core::hint::spin_loop();
        }
    }
}
