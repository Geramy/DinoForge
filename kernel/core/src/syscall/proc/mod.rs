//! Process lifecycle, demand-paged ELF64 + `PT_INTERP` loader, console debug I/O,
//! clock, fault trampoline, and core-lease syscalls.

mod exit_signal;
mod loader;
mod reap;
mod sandbox_setup;
mod sched_ctl;
mod spawn_ex;
mod spawn_ex_sync;
mod spawn_sync;

pub(crate) use exit_signal::{
    handle_fault_handler_register, handle_get_pid_tid, handle_kill_signal, handle_task_exit,
    handle_task_get_extra_fds, handle_task_get_stdio,
};
pub(crate) use reap::handle_task_wait;
pub(crate) use sched_ctl::{
    handle_core_lease_acquire, handle_core_lease_release, handle_preempt_ctl_map,
    handle_yield_safe_point,
};
pub(crate) use spawn_ex::{handle_task_spawn_ex, handle_task_spawn_ex_fds};
pub(crate) use spawn_sync::handle_task_spawn;

use crate::state::{SYSCALL_STATE, USER_VA_LIMIT, current_caller_pid_registered, valid_user_range};
use kernel_hal::{Arch, PageTable as _, PlatformDevices, VirtAddr};
use runtime_abi::syscall::Errno;

fn copy_from_user_safe<A: Arch>(user_va: u64, dst: &mut [u8]) -> Result<(), Errno> {
    if dst.is_empty() {
        return Ok(());
    }
    if user_va < 4096
        || user_va
            .checked_add(dst.len() as u64)
            .is_none_or(|end| end >= USER_VA_LIMIT)
    {
        return Err(Errno::Fault);
    }
    if A::HHDM_OFFSET == 0 {
        let src = unsafe { core::slice::from_raw_parts(user_va as *const u8, dst.len()) };
        dst.copy_from_slice(src);
        return Ok(());
    }
    let ps = (A::PAGE_SIZE as u64).max(4096);
    let pt = A::active_page_table();
    let mut copied = 0usize;
    while copied < dst.len() {
        let cur_va = user_va + copied as u64;
        let page_va = cur_va & !(ps - 1);
        let page_off = (cur_va - page_va) as usize;
        let chunk = (dst.len() - copied).min((ps as usize) - page_off);
        let pa = pt
            .translate(VirtAddr::new(page_va))
            .ok_or(Errno::Fault)?;
        let src = (A::HHDM_OFFSET.wrapping_add(pa.as_u64()) + page_off as u64) as *const u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst[copied..copied + chunk].as_mut_ptr(), chunk);
        }
        copied += chunk;
    }
    Ok(())
}

fn copy_to_user_safe<A: Arch>(user_va: u64, src: &[u8]) -> Result<(), Errno> {
    if src.is_empty() {
        return Ok(());
    }
    if user_va < 4096
        || user_va
            .checked_add(src.len() as u64)
            .is_none_or(|end| end >= USER_VA_LIMIT)
    {
        return Err(Errno::Fault);
    }
    if A::HHDM_OFFSET == 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), user_va as *mut u8, src.len());
        }
        return Ok(());
    }
    let ps = (A::PAGE_SIZE as u64).max(4096);
    let pt = A::active_page_table();
    let mut copied = 0usize;
    while copied < src.len() {
        let cur_va = user_va + copied as u64;
        let page_va = cur_va & !(ps - 1);
        let page_off = (cur_va - page_va) as usize;
        let chunk = (src.len() - copied).min((ps as usize) - page_off);
        let pa = pt
            .translate(VirtAddr::new(page_va))
            .ok_or(Errno::Fault)?;
        let dst = (A::HHDM_OFFSET.wrapping_add(pa.as_u64()) + page_off as u64) as *mut u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src[copied..copied + chunk].as_ptr(), dst, chunk);
        }
        copied += chunk;
    }
    Ok(())
}

pub(crate) fn handle_debug_write<A: Arch, P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 4096) {
        return Errno::Inval as isize;
    }
    let len = a1 as usize;
    if len == 0 {
        return 0;
    }
    let mut kbuf = [0u8; 4096];
    if let Err(e) = copy_from_user_safe::<A>(a0, &mut kbuf[..len]) {
        return e as isize;
    }
    if let Ok(s) = core::str::from_utf8(&kbuf[..len]) {
        let st = SYSCALL_STATE.lock();
        if st.devices_ptr != 0 {
            unsafe {
                let devs = &mut *(st.devices_ptr as *mut P);
                devs.write_console(s);
            }
        }
        return len as isize;
    }
    Errno::Inval as isize
}

fn yield_or_halt_for_console<A: Arch>() {
    let cpu_id = (A::cpu_id().0 as usize % crate::sched::MAX_CORES) as u16;
    let cur_tls = A::get_user_tls();
    let _ = crate::state::ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    let plan_opt = {
        let mut sched = crate::state::SCHEDULER.lock();
        let cur = sched.current_tid(cpu_id);
        let pre = sched.is_preemptive_mode();
        if cpu_id == 0 {
            sched.yield_current();
        } else {
            sched.yield_current_on(cpu_id);
        }
        if pre {
            if let Some(tid) = cur
                && let Some(idx) = sched.find_by_tid(tid)
                && let Some(tcb) = sched.task_mut(idx)
            {
                tcb.user_tls = cur_tls;
            }
            let p = sched.prepare_context_switch(cpu_id, cur);
            if p.is_none()
                && let Some(tid) = cur
            {
                sched.restore_current_running_tid(cpu_id, tid);
            }
            p
        } else {
            if sched.pick_next(cpu_id).is_none()
                && let Some(tid) = cur
            {
                sched.restore_current_running_tid(cpu_id, tid);
            }
            None
        }
    };
    if let Some(plan) = plan_opt {
        crate::state::execute_switch_plan::<A>(cpu_id, plan, 0);
    } else {
        A::halt_once();
        A::spin_hint();
    }
}

pub(crate) fn handle_debug_read<A: Arch, P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a0, a1, 256) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let blocking = a2 != 0;
    loop {
        let byte_opt = {
            let st = SYSCALL_STATE.lock();
            if st.devices_ptr == 0 {
                return 0;
            }
            let devs = unsafe { &mut *(st.devices_ptr as *mut P) };
            devs.read_console_byte()
        };
        if let Some(b) = byte_opt {
            if let Err(e) = copy_to_user_safe::<A>(a0, &[b]) {
                return e as isize;
            }
            return 1;
        }
        if !blocking {
            return 0;
        }
        yield_or_halt_for_console::<A>();
    }
}

pub(crate) fn handle_proc_get_args<A: Arch>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 4096) {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    let mut kbuf = [0u8; 4096];
    let n = {
        let st = SYSCALL_STATE.lock();
        if caller_pid != 0
            && let Some(pcb) = st.processes.get(&caller_pid)
        {
            let n = pcb.args.len().min(a1 as usize).min(kbuf.len());
            if n > 0 {
                kbuf[..n].copy_from_slice(&pcb.args[..n]);
            }
            n
        } else if !st.proc_args_ext.is_empty() {
            let n = st.proc_args_ext.len().min(a1 as usize).min(kbuf.len());
            if n > 0 {
                kbuf[..n].copy_from_slice(&st.proc_args_ext[..n]);
            }
            n
        } else {
            let n = st.proc_args_len.min(a1 as usize).min(kbuf.len());
            if n > 0 {
                kbuf[..n].copy_from_slice(&st.proc_args[..n]);
            }
            n
        }
    };
    if n > 0
        && let Err(e) = copy_to_user_safe::<A>(a0, &kbuf[..n])
    {
        return e as isize;
    }
    n as isize
}

pub(crate) fn handle_clock_now_ns<A: Arch>() -> isize {
    A::now_ns() as isize
}
