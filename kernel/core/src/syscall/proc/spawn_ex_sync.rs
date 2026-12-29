//! Non-preemptive synchronous fallback path for `TaskSpawnEx`.

use super::loader::prepare_demand_process;
use super::reap::{
    cleanup_reaped_thread_records, reap_async_child_process, reap_child_threads_before_reclaim,
    release_mm_shared_ro_and_pt,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::{MAX_CORES, Pid};
use crate::state::{
    ChildProcRecord, MAX_PATH_LEN, ProcessControlBlock, SCHEDULER, SYSCALL_STATE, SharedVmoKey,
    current_caller_pid, resolve_rel_path,
};
use crate::syscall::ipc::{
    collect_and_remove_extra_fds, collect_and_remove_stdio_caps, dup_extra_fds_for_child,
    dup_stdio_slots_for_child, release_removed_extra_caps, release_removed_stdio_caps,
    stdio_kind_for_cap_object,
};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_hal::{Arch, PageTable, PlatformDevices};
use runtime_abi::syscall::{
    CapId, CapRights, ChildExtraFdDesc, Errno, STDIO_CAP_CLOSED, SpawnExDesc, SpawnFdMap,
    StdioSlotDesc,
};

pub(super) fn spawn_ex_sync<A: Arch, P: PlatformDevices>(
    desc: &SpawnExDesc,
    extra_maps: &[SpawnFdMap],
    raw_path: &str,
    args_ext: Vec<u8>,
    env_ext: Vec<u8>,
    parent_pt: &A::PageTable,
    saved_tls: u64,
) -> isize {
    let mut args_buf = [0u8; 128];
    let args_len = args_ext.len().min(128);
    if args_len > 0 {
        args_buf[..args_len].copy_from_slice(&args_ext[..args_len]);
    }
    let mut env_buf = [0u8; 256];
    let env_len = env_ext.len().min(256);
    if env_len > 0 {
        env_buf[..env_len].copy_from_slice(&env_ext[..env_len]);
    }

    let caller_pid = current_caller_pid::<A>();
    let (mut prep, child_pid, parent_pid, child_mm) = {
        let mut st = SYSCALL_STATE.lock();

        for h in [desc.stdin_h, desc.stdout_h, desc.stderr_h] {
            if h != 0 && h != STDIO_CAP_CLOSED {
                let Some(entry) = st.caps.get(CapId(h), CapRights::NONE) else {
                    return Errno::BadCap as isize;
                };
                if stdio_kind_for_cap_object(&entry.object).is_none() {
                    return Errno::BadCap as isize;
                }
            }
        }
        for m in extra_maps {
            let Some(entry) = st.caps.get(CapId(m.cap_id), CapRights::NONE) else {
                return Errno::BadCap as isize;
            };
            if stdio_kind_for_cap_object(&entry.object).is_none() {
                return Errno::BadCap as isize;
            }
        }
        if !st.has_free_child_proc_slot() {
            return Errno::NoMem as isize;
        }

        let mut rel_path_buf = [0u8; MAX_PATH_LEN];
        let cwd_str = st.cwd_str_for(caller_pid);
        let Some(rel_len) = resolve_rel_path(cwd_str, raw_path, &mut rel_path_buf) else {
            return Errno::Inval as isize;
        };
        let Ok(path_str) = core::str::from_utf8(&rel_path_buf[..rel_len]) else {
            return Errno::Inval as isize;
        };
        let path_owned = String::from(path_str);

        let prep = match prepare_demand_process::<A, P>(
            &mut st,
            parent_pt,
            &path_owned,
            &args_ext,
            &env_ext,
            0,
            0,
            0,
            false,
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
        pcb.env = env_ext.clone();
        pcb.stdio_handles = [desc.stdin_h, desc.stdout_h, desc.stderr_h];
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
        (prep, child_pid, parent_pid, child_mm)
    };

    let stdio_slots = match dup_stdio_slots_for_child(
        child_pid,
        [desc.stdin_h, desc.stdout_h, desc.stderr_h],
    ) {
        Ok(s) => s,
        Err(e) => {
            let (removed_stdio, removed_extra) = {
                let mut st = SYSCALL_STATE.lock();
                if st.alloc_ptr != 0 {
                    let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
                    let freed = prep.child_pt.reclaim_lower_half(alloc);
                    st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
                }
                release_mm_shared_ro_and_pt(&mut st, &child_mm);
                reap_async_child_process(&mut st, child_pid)
            };
            release_removed_stdio_caps(child_pid, removed_stdio);
            release_removed_extra_caps(child_pid, removed_extra);
            return e as isize;
        }
    };
    let extra_fds = if extra_maps.is_empty() {
        Vec::new()
    } else {
        match dup_extra_fds_for_child(child_pid, extra_maps) {
            Ok(v) => v,
            Err(e) => {
                let (removed_stdio, removed_extra) = {
                    let mut st = SYSCALL_STATE.lock();
                    if let Some(pcb) = st.processes.get_mut(&child_pid) {
                        pcb.stdio_slots = stdio_slots;
                    }
                    if st.alloc_ptr != 0 {
                        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
                        let freed = prep.child_pt.reclaim_lower_half(alloc);
                        st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
                    }
                    release_mm_shared_ro_and_pt(&mut st, &child_mm);
                    reap_async_child_process(&mut st, child_pid)
                };
                release_removed_stdio_caps(child_pid, removed_stdio);
                release_removed_extra_caps(child_pid, removed_extra);
                return e as isize;
            }
        }
    };

    let (
        mut child_pt,
        entry_va,
        user_stack_top,
        saved_pid,
        saved_mm,
        saved_args,
        saved_args_len,
        saved_args_ext,
        saved_env,
        saved_env_len,
        saved_env_ext,
        saved_stdio,
        saved_stdio_slots,
        saved_extra_fds,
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
        if let Some(pcb) = st.processes.get_mut(&child_pid) {
            pcb.stdio_slots = stdio_slots;
            pcb.extra_fds = extra_fds.clone();
        }

        let saved_pid = st.active_pid;
        let saved_mm = st.active_mm.replace(Arc::clone(&child_mm));
        let saved_args = st.proc_args;
        let saved_args_len = st.proc_args_len;
        let saved_args_ext = core::mem::replace(&mut st.proc_args_ext, args_ext);
        let saved_env = st.proc_env;
        let saved_env_len = st.proc_env_len;
        let saved_env_ext = core::mem::replace(&mut st.proc_env_ext, env_ext);
        let saved_stdio = st.stdio_handles;
        let saved_stdio_slots = st.stdio_slots;
        let saved_extra_fds: Vec<ChildExtraFdDesc> =
            core::mem::replace(&mut st.extra_fds, extra_fds);
        let saved_mmap = st.next_user_mmap_va;
        let saved_aspace = Box::new(core::mem::replace(&mut st.demand_aspace, prep.aspace));
        let saved_fault = st.fault_handler.take();
        let saved_shared_vas: BTreeMap<u64, SharedVmoKey> =
            core::mem::take(&mut st.shared_ro_va_map);
        let saved_sandbox = st.active_sandbox;
        let saved_app_id = st.active_app_id;
        let saved_app_id_len = st.active_app_id_len;
        let saved_audit = st.active_audit;
        let saved_has_manifest = st.active_has_manifest;
        let saved_revoked = st.active_revoked;

        st.active_pid = child_pid;
        st.proc_args = args_buf;
        st.proc_args_len = args_len;
        st.proc_env = env_buf;
        st.proc_env_len = env_len;
        st.stdio_handles = [desc.stdin_h, desc.stdout_h, desc.stderr_h];
        st.stdio_slots = stdio_slots;
        st.next_user_mmap_va = 0x1000_0000;
        st.active_sandbox = prep.sandbox;
        st.active_app_id = prep.app_id;
        st.active_app_id_len = prep.app_id_len;
        st.active_audit = prep.audit;
        st.active_has_manifest = prep.has_manifest;
        st.active_revoked = false;

        (
            prep.child_pt,
            prep.entry_va,
            prep.user_stack_top,
            saved_pid,
            saved_mm,
            saved_args,
            saved_args_len,
            saved_args_ext,
            saved_env,
            saved_env_len,
            saved_env_ext,
            saved_stdio,
            saved_stdio_slots,
            saved_extra_fds,
            saved_mmap,
            saved_aspace,
            saved_fault,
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
    let (removed_stdio, removed_extra) = {
        let mut st = SYSCALL_STATE.lock();
        cleanup_reaped_thread_records(&mut st, &reaped_tids);
        release_mm_shared_ro_and_pt(&mut st, &child_mm);
        st.release_active_shared_ro_pages::<A>(&mut child_pt);
        st.active_pid = saved_pid;
        st.active_mm = saved_mm;
        st.proc_args = saved_args;
        st.proc_args_len = saved_args_len;
        st.proc_args_ext = saved_args_ext;
        st.proc_env = saved_env;
        st.proc_env_len = saved_env_len;
        st.proc_env_ext = saved_env_ext;
        st.stdio_handles = saved_stdio;
        st.stdio_slots = saved_stdio_slots;
        st.extra_fds = saved_extra_fds;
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
        let mut slots = [StdioSlotDesc::empty(); 3];
        let mut extra = Vec::new();
        if let Some(pcb) = st.processes.get_mut(&child_pid) {
            pcb.exited = true;
            pcb.exit_code = exit_code;
            slots = core::mem::replace(&mut pcb.stdio_slots, [StdioSlotDesc::empty(); 3]);
            extra = core::mem::take(&mut pcb.extra_fds);
        }
        let removed_stdio = collect_and_remove_stdio_caps(&mut st, &mut slots);
        let removed_extra = collect_and_remove_extra_fds(&mut st, &mut extra);
        if st.alloc_ptr != 0 {
            st.reclaim_all_dma_staging(A::PAGE_SIZE);
            let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
            let freed = child_pt.reclaim_lower_half(alloc);
            st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
        }
        let _ = st.alloc_child_proc_slot(ChildProcRecord {
            pid: child_pid,
            parent_pid,
            exited: true,
            exit_code,
        });
        (removed_stdio, removed_extra)
    };
    release_removed_stdio_caps(child_pid, removed_stdio);
    release_removed_extra_caps(child_pid, removed_extra);
    child_pid as isize
}
