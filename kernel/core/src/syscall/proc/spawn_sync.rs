//! Synchronous `TaskSpawn` syscall implementation.

use super::loader::prepare_demand_process;
use super::reap::{
    cleanup_reaped_thread_records, reap_child_threads_before_reclaim, release_mm_shared_ro_and_pt,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::{MAX_CORES, Pid};
use crate::state::{
    MAX_PATH_LEN, ProcessControlBlock, SCHEDULER, SYSCALL_STATE, current_caller_pid,
    normalize_path, valid_user_range,
};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use kernel_hal::{Arch, PageTable, PlatformDevices};
use runtime_abi::syscall::Errno;

pub(crate) fn handle_task_spawn<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    if a1 == 0 || !valid_user_range(a0, a1, MAX_PATH_LEN as u64) {
        return Errno::Inval as isize;
    }
    if a3 > 0 && !valid_user_range(a2, a3, 4096) {
        return Errno::Inval as isize;
    }
    let path_len = a1 as usize;
    let mut path_buf = vec![0u8; path_len];
    unsafe {
        core::ptr::copy_nonoverlapping(a0 as *const u8, path_buf.as_mut_ptr(), path_len);
    }
    let args_len_full = a3 as usize;
    let mut args_ext = vec![0u8; args_len_full];
    if args_len_full > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(a2 as *const u8, args_ext.as_mut_ptr(), args_len_full);
        }
    }
    let mut args_buf = [0u8; 128];
    let args_len = args_len_full.min(128);
    if args_len > 0 {
        args_buf[..args_len].copy_from_slice(&args_ext[..args_len]);
    }
    let path_str = match core::str::from_utf8(&path_buf)
        .ok()
        .and_then(normalize_path)
    {
        Some(p) => p,
        None => return Errno::Inval as isize,
    };

    let parent_pt = A::active_page_table();
    let saved_tls = A::get_user_tls();
    let caller_pid = current_caller_pid::<A>();
    let (
        mut child_pt,
        child_mm,
        entry_va,
        user_stack_top,
        child_pid,
        saved_pid,
        saved_mm,
        saved_args,
        saved_args_len,
        saved_args_ext,
        saved_mmap,
        saved_aspace,
        saved_fault_handler,
        saved_shared_vas,
        saved_sandbox,
        saved_app_id,
        saved_app_id_len,
        saved_audit,
        saved_has_manifest,
        saved_revoked,
    ) = {
        let mut st = SYSCALL_STATE.lock();
        let prep = match prepare_demand_process::<A, P>(
            &mut st,
            &parent_pt,
            path_str,
            &args_ext,
            &[],
            0,
            0,
            0,
            true,
        ) {
            Ok(p) => p,
            Err(e) => return e as isize,
        };

        let child_pid = st.next_child_pid;
        st.next_child_pid = st.next_child_pid.wrapping_add(1).max(2);
        let parent_pid = if caller_pid != 0 {
            caller_pid
        } else {
            st.active_pid
        };
        let mut pcb = ProcessControlBlock::new(child_pid, parent_pid, 0);
        pcb.cwd = String::from(st.cwd_str_for(caller_pid));
        pcb.args = args_ext.clone();
        pcb.sandbox = prep.sandbox;
        pcb.app_id = String::from(
            core::str::from_utf8(&prep.app_id[..prep.app_id_len]).unwrap_or(""),
        );
        pcb.audit = prep.audit;
        pcb.has_manifest = prep.has_manifest;
        let child_mm = Arc::clone(&pcb.mm);
        {
            let mut mm_g = child_mm.lock();
            mm_g.demand_aspace = prep.aspace.clone();
            mm_g.user_stack_top = prep.user_stack_top;
            mm_g.user_stack_guard_va = prep.user_stack_guard_va;
        }
        st.processes.insert(child_pid, pcb);

        let saved_pid = st.active_pid;
        let saved_mm = st.active_mm.replace(Arc::clone(&child_mm));
        let saved_args = st.proc_args;
        let saved_args_len = st.proc_args_len;
        let saved_args_ext = core::mem::replace(&mut st.proc_args_ext, args_ext);
        let saved_mmap = st.next_user_mmap_va;
        let saved_aspace = Box::new(core::mem::replace(&mut st.demand_aspace, prep.aspace));
        let saved_fault_handler = st.fault_handler.take();
        let saved_shared_vas = core::mem::take(&mut st.shared_ro_va_map);
        let saved_sandbox = st.active_sandbox;
        let saved_app_id = st.active_app_id;
        let saved_app_id_len = st.active_app_id_len;
        let saved_audit = st.active_audit;
        let saved_has_manifest = st.active_has_manifest;
        let saved_revoked = st.active_revoked;

        st.active_pid = child_pid;
        st.proc_args = args_buf;
        st.proc_args_len = args_len;
        st.next_user_mmap_va = 0x1000_0000;
        st.active_sandbox = prep.sandbox;
        st.active_app_id = prep.app_id;
        st.active_app_id_len = prep.app_id_len;
        st.active_audit = prep.audit;
        st.active_has_manifest = prep.has_manifest;
        st.active_revoked = false;
        (
            prep.child_pt,
            child_mm,
            prep.entry_va,
            prep.user_stack_top,
            child_pid,
            saved_pid,
            saved_mm,
            saved_args,
            saved_args_len,
            saved_args_ext,
            saved_mmap,
            saved_aspace,
            saved_fault_handler,
            saved_shared_vas,
            saved_sandbox,
            saved_app_id,
            saved_app_id_len,
            saved_audit,
            saved_has_manifest,
            saved_revoked,
        )
    };

    A::set_user_tls(0);
    child_pt.activate();
    {
        child_mm.lock().set_pt::<A>(A::active_page_table());
    }
    let (saved_tcb_pid, saved_tcb_mm) = {
        let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task_mut(idx)
        {
            tcb.sync_spawn_depth = tcb.sync_spawn_depth.saturating_add(1);
            let prev_pid = tcb.pid;
            let prev_mm = tcb.mm.replace(Arc::clone(&child_mm));
            tcb.pid = Pid(child_pid);
            (prev_pid, prev_mm)
        } else {
            (Pid(saved_pid), None)
        }
    };
    let exit_code = unsafe { A::enter_userspace(entry_va, user_stack_top) };
    {
        let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task_mut(idx)
        {
            tcb.sync_spawn_depth = tcb.sync_spawn_depth.saturating_sub(1);
            tcb.pid = saved_tcb_pid;
            tcb.mm = saved_tcb_mm;
        }
    }
    parent_pt.activate();
    A::set_user_tls(saved_tls);

    let reaped_tids = reap_child_threads_before_reclaim::<A>(child_pid);
    {
        let mut st = SYSCALL_STATE.lock();
        cleanup_reaped_thread_records(&mut st, &reaped_tids);
        release_mm_shared_ro_and_pt(&mut st, &child_mm);
        st.release_active_shared_ro_pages::<A>(&mut child_pt);
        st.active_pid = saved_pid;
        st.active_mm = saved_mm;
        st.proc_args = saved_args;
        st.proc_args_len = saved_args_len;
        st.proc_args_ext = saved_args_ext;
        st.next_user_mmap_va = saved_mmap;
        st.demand_aspace = *saved_aspace;
        st.fault_handler = saved_fault_handler;
        st.shared_ro_va_map = saved_shared_vas;
        st.active_sandbox = saved_sandbox;
        st.active_app_id = saved_app_id;
        st.active_app_id_len = saved_app_id_len;
        st.active_audit = saved_audit;
        st.active_has_manifest = saved_has_manifest;
        st.active_revoked = saved_revoked;
        st.processes.remove(&child_pid);
        if st.alloc_ptr != 0 {
            st.reclaim_all_dma_staging(A::PAGE_SIZE);
            let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
            let freed = child_pt.reclaim_lower_half(alloc);
            st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
        }
    }
    exit_code
}
