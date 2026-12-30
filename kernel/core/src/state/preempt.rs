use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use kernel_hal::{Arch, PageTable, TaskContext};

use crate::sched::{MAX_CORES, SwitchPlan};
use super::{SCHEDULER, SYSCALL_STATE};

static TIMER_HOOK_TICKS: AtomicU64 = AtomicU64::new(0);
pub(super) static CPU_LAUNCH_KIND: [core::sync::atomic::AtomicU8; MAX_CORES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; MAX_CORES];
static CPU_LAUNCH_ARG: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
pub(super) static CPU_IN_SCHED_USER_THREAD: [AtomicBool; MAX_CORES] = [const { AtomicBool::new(false) }; MAX_CORES];
static PENDING_TIMER_SUBTICK_MASK: AtomicU64 = AtomicU64::new(0);
static CPU_IDLE_CTX_PTR: [AtomicUsize; MAX_CORES] = [const { AtomicUsize::new(0) }; MAX_CORES];
static CPU_IDLE_KSTACK_PTR: [AtomicUsize; MAX_CORES] = [const { AtomicUsize::new(0) }; MAX_CORES];
static KERNEL_IDLE_PT_PTR: AtomicUsize = AtomicUsize::new(0);
static KERNEL_IDLE_PT_ACTIVATE_FN: AtomicU64 = AtomicU64::new(0);
static KERNEL_IDLE_PT_DROP_FN: AtomicU64 = AtomicU64::new(0);
static CURRENT_CPU_FN: AtomicU64 = AtomicU64::new(0);
static HALT_ONCE_FN: AtomicU64 = AtomicU64::new(0);
static EXECUTE_PLAN_FN: AtomicU64 = AtomicU64::new(0);
static PREPARE_SWITCH_CTX_FN: AtomicU64 = AtomicU64::new(0);
static SEND_RESCHED_IPI_FN: AtomicU64 = AtomicU64::new(0);
static ARM_SUBTICK_TIMER_FN: AtomicU64 = AtomicU64::new(0);

/// Registers monomorphized preemption/CPU-ID hooks for non-generic syscall entry points
/// (`TaskWait`, `ThreadJoin`, `KillSignal`).
pub fn register_preempt_ops<A: Arch>() {
    fn cur_cpu<A: Arch>() -> u16 { (A::cpu_id().0 as usize % MAX_CORES) as u16 }
    fn halt_once_impl<A: Arch>() { A::halt_once(); }
    fn execute_plan_impl<A: Arch>(cpu_id: u16, plan: SwitchPlan) { execute_switch_plan::<A>(cpu_id, plan, 0); }
    fn prepare_switch_ctx_impl<A: Arch>(cpu_id: u16) -> u64 {
        let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
        A::get_user_tls()
    }
    fn send_resched_ipi_impl<A: Arch>() { A::send_resched_ipi(); }
    fn arm_subtick_timer_impl<A: Arch>(delta_ns: u64) { A::arm_subtick_timer_ns(delta_ns); }
    CURRENT_CPU_FN.store(cur_cpu::<A> as *const () as usize as u64, Ordering::Release);
    HALT_ONCE_FN.store(halt_once_impl::<A> as *const () as usize as u64, Ordering::Release);
    EXECUTE_PLAN_FN.store(execute_plan_impl::<A> as *const () as usize as u64, Ordering::Release);
    PREPARE_SWITCH_CTX_FN.store(prepare_switch_ctx_impl::<A> as *const () as usize as u64, Ordering::Release);
    SEND_RESCHED_IPI_FN.store(send_resched_ipi_impl::<A> as *const () as usize as u64, Ordering::Release);
    ARM_SUBTICK_TIMER_FN.store(arm_subtick_timer_impl::<A> as *const () as usize as u64, Ordering::Release);
}

#[inline]
pub(crate) fn current_cpu_id_u16() -> u16 {
    let addr = CURRENT_CPU_FN.load(Ordering::Acquire);
    if addr != 0 {
        let f: fn() -> u16 = unsafe { core::mem::transmute(addr as usize) };
        f()
    } else {
        0
    }
}

/// Returns the PID of the task currently running on the calling CPU, or `0` if unscheduled.
/// Callers must invoke this BEFORE locking `SYSCALL_STATE` to preserve lock ordering.
pub(crate) fn current_caller_pid<A: Arch>() -> u32 {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let sched = SCHEDULER.lock();
    sched.current_task(cpu_id).and_then(|i| sched.task(i)).map(|t| t.pid.0).unwrap_or(0)
}

/// Non-generic variant of [`current_caller_pid`] using the registered CPU-ID hook.
/// Callers must invoke this BEFORE locking `SYSCALL_STATE` to preserve lock ordering.
pub(crate) fn current_caller_pid_registered() -> u32 {
    let cpu_id = current_cpu_id_u16();
    let sched = SCHEDULER.lock();
    sched.current_task(cpu_id).and_then(|i| sched.task(i)).map(|t| t.pid.0).unwrap_or(0)
}

#[inline]
pub(crate) fn prepare_switch_ctx_registered(cpu_id: u16) -> u64 {
    let addr = PREPARE_SWITCH_CTX_FN.load(Ordering::Acquire);
    if addr != 0 { (unsafe { core::mem::transmute::<usize, fn(u16) -> u64>(addr as usize) })(cpu_id) } else { 0 }
}

#[inline]
pub(crate) fn execute_plan_registered(cpu_id: u16, plan: SwitchPlan) {
    let addr = EXECUTE_PLAN_FN.load(Ordering::Acquire);
    if addr != 0 { (unsafe { core::mem::transmute::<usize, fn(u16, SwitchPlan)>(addr as usize) })(cpu_id, plan); }
}

#[inline]
pub(crate) fn send_resched_ipi_registered() {
    let addr = SEND_RESCHED_IPI_FN.load(Ordering::Acquire);
    if addr != 0 { (unsafe { core::mem::transmute::<usize, fn()>(addr as usize) })(); }
}

#[inline]
pub(crate) fn arm_subtick_timer_registered(delta_ns: u64) {
    let addr = ARM_SUBTICK_TIMER_FN.load(Ordering::Acquire);
    if addr != 0 { (unsafe { core::mem::transmute::<usize, fn(u64)>(addr as usize) })(delta_ns); }
}

pub(crate) fn halt_once_registered() {
    let addr = HALT_ONCE_FN.load(Ordering::Acquire);
    if addr != 0 { (unsafe { core::mem::transmute::<usize, fn()>(addr as usize) })(); } else { core::hint::spin_loop(); }
}

pub(crate) fn set_cpu_thread_launch(cpu_id: usize, is_thread: bool, arg: u64) {
    let idx = cpu_id % MAX_CORES;
    CPU_LAUNCH_ARG[idx].store(arg, Ordering::Release);
    CPU_LAUNCH_KIND[idx].store(if is_thread { 1 } else { 2 }, Ordering::Release);
}

pub fn take_cpu_thread_launch_kind(cpu_id: usize) -> (u8, u64) {
    let idx = cpu_id % MAX_CORES;
    let kind = CPU_LAUNCH_KIND[idx].swap(0, Ordering::AcqRel);
    if kind != 0 { (kind, CPU_LAUNCH_ARG[idx].load(Ordering::Acquire)) } else { (0, 0) }
}

pub fn take_cpu_thread_launch(cpu_id: usize) -> Option<u64> {
    let (kind, arg) = take_cpu_thread_launch_kind(cpu_id);
    if kind != 0 { Some(arg) } else { None }
}

pub fn is_in_sched_user_thread(cpu_id: usize) -> bool { CPU_IN_SCHED_USER_THREAD[cpu_id % MAX_CORES].load(Ordering::Acquire) }

pub(crate) fn set_kernel_idle_pt<A: Arch>(pt: A::PageTable) {
    fn activate_impl<A: Arch>(ptr: usize) { unsafe { (&*(ptr as *const A::PageTable)).activate() }; }
    fn drop_impl<A: Arch>(ptr: usize) { unsafe { drop(Box::from_raw(ptr as *mut A::PageTable)) }; }
    let boxed = Box::into_raw(Box::new(pt)) as usize;
    let old = KERNEL_IDLE_PT_PTR.swap(boxed, Ordering::AcqRel);
    let old_drop = KERNEL_IDLE_PT_DROP_FN.swap(drop_impl::<A> as *const () as usize as u64, Ordering::AcqRel);
    KERNEL_IDLE_PT_ACTIVATE_FN.store(activate_impl::<A> as *const () as usize as u64, Ordering::Release);
    if old != 0 && old_drop != 0 {
        let df: fn(usize) = unsafe { core::mem::transmute(old_drop as usize) };
        df(old);
    }
}

#[inline]
pub(crate) fn activate_kernel_idle_pt() {
    let ptr = KERNEL_IDLE_PT_PTR.load(Ordering::Acquire);
    let f_addr = KERNEL_IDLE_PT_ACTIVATE_FN.load(Ordering::Acquire);
    if ptr != 0 && f_addr != 0 {
        let f: fn(usize) = unsafe { core::mem::transmute(f_addr as usize) };
        f(ptr);
    }
}

pub(crate) fn ensure_cpu_idle_ctx<A: Arch>(cpu_id: usize) -> usize {
    let idx = cpu_id % MAX_CORES;
    let existing = CPU_IDLE_CTX_PTR[idx].load(Ordering::Acquire);
    if existing != 0 { return existing; }
    let ks = Box::new([0u8; 32768]);
    let stack_top = ((ks.as_ptr() as u64) + 32768) & !15;
    let ks_raw = Box::into_raw(ks) as usize;
    let ctx = Box::new(A::Context::new_kernel_thread(ap_scheduler_loop::<A>, idx, stack_top));
    let ctx_raw = Box::into_raw(ctx) as usize;
    if CPU_IDLE_CTX_PTR[idx].compare_exchange(0, ctx_raw, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        CPU_IDLE_KSTACK_PTR[idx].store(ks_raw, Ordering::Release);
        ctx_raw
    } else {
        unsafe { drop(Box::from_raw(ctx_raw as *mut A::Context)); drop(Box::from_raw(ks_raw as *mut [u8; 32768])); }
        CPU_IDLE_CTX_PTR[idx].load(Ordering::Acquire)
    }
}

/// Entry point for secondary SMP cores and per-CPU idle contexts waiting for runnable threads.
pub fn ap_scheduler_loop<A: Arch>(cpu_id: usize) -> ! {
    A::disable_irqs();
    let cpu = (cpu_id % MAX_CORES) as u16;
    let my_idle_ctx = ensure_cpu_idle_ctx::<A>(cpu_id);
    if SCHEDULER.lock().finish_context_switch(cpu) {
        A::send_resched_ipi();
    }

    loop {
        let (plan_opt, wake_other) = {
            let mut sched = SCHEDULER.lock();
            if sched.is_preemptive_mode() {
                let wake = sched.finish_context_switch(cpu);
                let p = sched.prepare_idle_switch(cpu);
                (p.filter(|pl| pl.next_idx.is_some()), wake)
            } else {
                (None, false)
            }
        };
        if wake_other { A::send_resched_ipi(); }
        if let Some(plan) = plan_opt {
            execute_switch_plan::<A>(cpu, plan, my_idle_ctx);
        } else {
            A::enable_irqs();
            A::halt_once();
            A::disable_irqs();
        }
    }
}

/// First-run kernel-to-user trampoline entered via `A::Context::new_kernel_thread` for tasks
/// created by `TaskSpawnEx` and `ThreadCreate`.
pub(crate) fn user_thread_trampoline<A: Arch>(slot_idx: usize) -> ! {
    let saved_irqs = A::save_and_disable_irqs();
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let (entry_va, stack_top, tls, arg, is_thread, mm_opt, wake_other) = {
        let mut sched = SCHEDULER.lock();
        let wake = sched.finish_context_switch(cpu_id);
        let t = sched.task(slot_idx).unwrap();
        (t.user_entry_va, t.user_stack_top, t.user_tls, t.user_arg, t.is_thread, t.mm.as_ref().map(Arc::clone), wake)
    };
    if wake_other { A::send_resched_ipi(); }

    if let Some(ref mm) = mm_opt
        && let Some(ref pt) = mm.lock().pt
    {
        pt.activate();
    }
    CPU_IN_SCHED_USER_THREAD[cpu_id as usize].store(true, Ordering::Release);
    A::set_user_tls(tls);
    set_cpu_thread_launch(cpu_id as usize, is_thread, arg);
    let code = unsafe { A::enter_userspace(entry_va, stack_top) };
    A::restore_irqs(saved_irqs);
    crate::syscall::proc::handle_task_exit::<A>(code as u64);
}

#[inline]
fn finish_switch_and_restore_tls<A: Arch>(cpu_id: u16) {
    let wake_other = {
        let mut sched = SCHEDULER.lock();
        let wake = sched.finish_context_switch(cpu_id);
        if let Some(cur_idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task(cur_idx)
        {
            A::set_user_tls(tcb.user_tls);
        }
        wake && sched.is_preemptive_mode()
    };
    if wake_other { A::send_resched_ipi(); }
}

pub(crate) fn execute_switch_plan<A: Arch>(cpu_id: u16, plan: SwitchPlan, fallback_old_ctx: usize) {
    let old_ctx_ptr = if plan.old_ctx_ptr != 0 { plan.old_ctx_ptr } else { fallback_old_ctx };
    if old_ctx_ptr == 0 {
        finish_switch_and_restore_tls::<A>((A::cpu_id().0 as usize % MAX_CORES) as u16);
        return;
    }
    let target_ctx_ptr = if plan.new_ctx_ptr != 0 {
        if let Some(ref mm) = plan.new_mm && let Some(ref pt) = mm.lock().pt { pt.activate(); }
        CPU_IN_SCHED_USER_THREAD[cpu_id as usize].store(plan.new_is_user_task, Ordering::Release);
        A::set_user_tls(plan.new_user_tls);
        plan.new_ctx_ptr
    } else {
        activate_kernel_idle_pt();
        CPU_IN_SCHED_USER_THREAD[cpu_id as usize].store(false, Ordering::Release);
        A::set_user_tls(0);
        ensure_cpu_idle_ctx::<A>(cpu_id as usize)
    };
    if old_ctx_ptr == target_ctx_ptr {
        finish_switch_and_restore_tls::<A>((A::cpu_id().0 as usize % MAX_CORES) as u16);
        return;
    }

    unsafe {
        if plan.lazy_simd_switch {
            A::switch_context_lazy(old_ctx_ptr as *mut A::Context, target_ctx_ptr as *const A::Context, plan.old_simd_dirty, plan.new_simd_dirty);
        } else {
            A::switch_context(old_ctx_ptr as *mut A::Context, target_ctx_ptr as *const A::Context);
        }
    }
    let resumed_cpu = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    finish_switch_and_restore_tls::<A>(resumed_cpu);
}

/// Returns the number of live hardware timer ticks delivered to `on_kernel_timer_tick`.
pub fn timer_hook_ticks() -> u64 {
    TIMER_HOOK_TICKS.load(Ordering::Relaxed)
}

/// Architecture-neutral hardware timer interrupt callback registered via `A::register_timer_hook`.
/// Uses `try_lock` to guarantee deadlock-free execution inside interrupt context.
pub fn on_kernel_timer_tick<A: Arch>() {
    TIMER_HOOK_TICKS.fetch_add(1, Ordering::Relaxed);
    dispatch_sched_interrupt::<A>(true);
}

/// Architecture-neutral cross-CPU reschedule IPI callback (`SGI_RESCHED` / `VECTOR_RESCHED_IPI`).
pub fn on_kernel_resched_ipi<A: Arch>() {
    dispatch_sched_interrupt::<A>(false);
}

fn try_lock_sched_bounded<'a>() -> Option<crate::sync::SpinLockGuard<'a, crate::sched::Scheduler<crate::sched::KernelSchedCtx>>> {
    for _ in 0..128 {
        if let Some(g) = SCHEDULER.try_lock() {
            return Some(g);
        }
        core::hint::spin_loop();
    }
    None
}

fn dispatch_sched_interrupt<A: Arch>(is_timer_tick: bool) {
    let now_ns = A::now_ns();
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let cpu_bit = 1u64 << ((cpu_id as usize) % 64);
    if is_timer_tick {
        let need_net_poll = !SCHEDULER.is_locked()
            && !SYSCALL_STATE.is_locked()
            && (super::irq::take_pending_nic_epoll_wake()
                || SCHEDULER.try_lock().is_some_and(|s| s.has_net_or_epoll_waiters()));
        if need_net_poll {
            crate::net_runtime::poll_net_nonblocking();
            if !SCHEDULER.is_locked() { crate::syscall::ipc::notify_epoll_net_ready(); }
        }
    }
    let syscall_locked = SYSCALL_STATE.try_lock().is_none();
    let cur_tls = A::get_user_tls();
    let mut sched_opt = try_lock_sched_bounded();
    let (wake_other_cpus, subtick_delta_ns, plan_opt) = if let Some(ref mut sched) = sched_opt {
        PENDING_TIMER_SUBTICK_MASK.fetch_and(!cpu_bit, Ordering::AcqRel);
        let resched = if is_timer_tick {
            sched.on_timer_tick_on(cpu_id, now_ns)
        } else {
            sched.on_resched_ipi_on(cpu_id, now_ns)
        };
        let pre = sched.is_preemptive_mode();
        // Never re-broadcast SGI/IPI from on_kernel_resched_ipi (prevents IRM=1 IPI livelock).
        let wake_others = is_timer_tick
            && pre
            && (0..sched.topology().num_cores())
                .any(|c| c != cpu_id as usize && sched.need_resched(c as u16));
        let can_preempt_cur = sched
            .current_task(cpu_id)
            .and_then(|cur_idx| sched.task_mut(cur_idx))
            .is_some_and(|tcb| {
                if tcb.arch_ctx_ptr != 0 && tcb.sync_spawn_depth == 0 {
                    tcb.user_tls = cur_tls;
                    true
                } else {
                    false
                }
            });
        let plan = if pre && resched && !syscall_locked && can_preempt_cur {
            sched.prepare_context_switch(cpu_id, None)
        } else {
            None
        };
        let mut subtick = if pre {
            sched.next_subtick_deadline_ns(cpu_id, now_ns).map(|dl| dl.saturating_sub(now_ns).max(1))
        } else {
            None
        };
        if pre && resched && plan.is_none() && (syscall_locked || !can_preempt_cur)
            && sched.current_task(cpu_id).and_then(|i| sched.task(i)).is_some_and(|t| t.sync_spawn_depth == 0)
        {
            subtick = Some(subtick.map_or(50_000, |s| s.min(50_000)));
        }
        (wake_others, subtick, plan)
    } else {
        if is_timer_tick {
            PENDING_TIMER_SUBTICK_MASK.fetch_or(cpu_bit, Ordering::Release);
            (false, Some(50_000), None)
        } else {
            (false, None, None)
        }
    };
    drop(sched_opt);
    if is_timer_tick && !SYSCALL_STATE.is_locked() {
        crate::power::tick_dvfs_registered(now_ns);
    }
    if wake_other_cpus { A::send_resched_ipi(); }
    if let Some(delta) = subtick_delta_ns { A::arm_subtick_timer_ns(delta); }
    if let Some(plan) = plan_opt { execute_switch_plan::<A>(cpu_id, plan, 0); }
}

