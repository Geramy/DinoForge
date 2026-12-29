//! `TaskSpawnEx` syscall entrypoint and preemptive SMP asynchronous spawn path.

use super::loader::prepare_demand_process;
use super::reap::reap_async_child_process;
use super::spawn_ex_sync::spawn_ex_sync;
use crate::sched::Pid;
use crate::state::{
    ChildProcRecord, MAX_PATH_LEN, ProcessControlBlock, SCHEDULER, SYSCALL_STATE,
    current_caller_pid, resolve_rel_path, user_thread_trampoline, valid_user_range,
};
use crate::syscall::ipc::{
    dup_extra_fds_for_child, dup_stdio_slots_for_child, release_removed_extra_caps,
    release_removed_stdio_caps, stdio_kind_for_cap_object,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use kernel_hal::{Arch, PlatformDevices};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, MAX_SPAWN_EXTRA_FDS, STDIO_CAP_CLOSED, SpawnExDesc, SpawnExFdsDesc,
    SpawnFdMap,
};

/// `SyscallNr::TaskSpawnEx` (`a0 = *const SpawnExDesc`)
pub(crate) fn handle_task_spawn_ex<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    let desc_size = core::mem::size_of::<SpawnExDesc>() as u64;
    if !valid_user_range(a0, desc_size, 256) {
        return Errno::Inval as isize;
    }
    let desc = unsafe { core::ptr::read_unaligned(a0 as *const SpawnExDesc) };
    spawn_ex_inner::<A, P>(&desc, &[])
}

/// `SyscallNr::TaskSpawnExFds` (`a0 = *const SpawnExFdsDesc`): extended spawn with `fd >= 3` table.
pub(crate) fn handle_task_spawn_ex_fds<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    let desc_size = core::mem::size_of::<SpawnExFdsDesc>() as u64;
    if !valid_user_range(a0, desc_size, 256) {
        return Errno::Inval as isize;
    }
    let desc = unsafe { core::ptr::read_unaligned(a0 as *const SpawnExFdsDesc) };
    if desc.extra_count > MAX_SPAWN_EXTRA_FDS as u64 {
        return Errno::Inval as isize;
    }
    let count = desc.extra_count as usize;
    let mut extra_maps = Vec::with_capacity(count);
    if count > 0 {
        let map_sz = core::mem::size_of::<SpawnFdMap>();
        let bytes = (count * map_sz) as u64;
        if !valid_user_range(desc.extra_ptr, bytes, (MAX_SPAWN_EXTRA_FDS * map_sz) as u64) {
            return Errno::Inval as isize;
        }
        for i in 0..count {
            let m = unsafe { core::ptr::read_unaligned((desc.extra_ptr as *const SpawnFdMap).add(i)) };
            if m.child_fd < 3 {
                return Errno::Inval as isize;
            }
            if m.cap_id == 0 || m.cap_id == STDIO_CAP_CLOSED {
                return Errno::BadCap as isize;
            }
            if extra_maps.iter().any(|prev: &SpawnFdMap| prev.child_fd == m.child_fd) {
                return Errno::Inval as isize;
            }
            extra_maps.push(m);
        }
    }
    spawn_ex_inner::<A, P>(&desc.base, &extra_maps)
}

fn log_spawn_ex_nomem<P: PlatformDevices>(dev_ptr: usize, path: &str, reason: &str) {
    if dev_ptr == 0 {
        return;
    }
    let msg = alloc::format!("[spawn_ex] NoMem path={path} reason={reason}\n");
    unsafe {
        let devs = &mut *(dev_ptr as *mut P);
        devs.write_console(&msg);
    }
}

fn spawn_ex_inner<A: Arch, P: PlatformDevices>(
    desc: &SpawnExDesc,
    extra_maps: &[SpawnFdMap],
) -> isize {

    if desc.path_len == 0 || !valid_user_range(desc.path_ptr, desc.path_len, MAX_PATH_LEN as u64) {
        return Errno::Inval as isize;
    }
    if desc.argv_len > 0 && !valid_user_range(desc.argv_ptr, desc.argv_len, 4096) {
        return Errno::Inval as isize;
    }
    if desc.envp_len > 0 && !valid_user_range(desc.envp_ptr, desc.envp_len, 4096) {
        return Errno::Inval as isize;
    }

    let path_len = desc.path_len as usize;
    let mut path_buf = vec![0u8; path_len];
    unsafe {
        core::ptr::copy_nonoverlapping(desc.path_ptr as *const u8, path_buf.as_mut_ptr(), path_len);
    }

    let args_len_full = desc.argv_len as usize;
    let mut args_ext = vec![0u8; args_len_full];
    if args_len_full > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                desc.argv_ptr as *const u8,
                args_ext.as_mut_ptr(),
                args_len_full,
            );
        }
    }

    let env_len_full = desc.envp_len as usize;
    let mut env_ext = vec![0u8; env_len_full];
    if env_len_full > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                desc.envp_ptr as *const u8,
                env_ext.as_mut_ptr(),
                env_len_full,
            );
        }
    }

    let Ok(raw_path) = core::str::from_utf8(&path_buf) else {
        return Errno::Inval as isize;
    };

    let parent_pt = A::active_page_table();
    let saved_tls = A::get_user_tls();
    let preemptive = SCHEDULER.lock().is_preemptive_mode();

    if !preemptive {
        return spawn_ex_sync::<A, P>(
            desc,
            extra_maps,
            raw_path,
            args_ext,
            env_ext,
            &parent_pt,
            saved_tls,
        );
    }

    let caller_pid = current_caller_pid::<A>();
    let (child_pid, child_mm, entry_va, user_stack_top, child_sched_prof, dev_ptr, path_owned) = {
        let mut st = SYSCALL_STATE.lock();
        let dev_ptr = st.devices_ptr;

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
            drop(st);
            log_spawn_ex_nomem::<P>(dev_ptr, raw_path, "no_child_proc_slot");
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
            &parent_pt,
            &path_owned,
            &args_ext,
            &env_ext,
            0,
            0,
            0,
            false,
        ) {
            Ok(p) => p,
            Err(e) => {
                drop(st);
                if e == Errno::NoMem {
                    log_spawn_ex_nomem::<P>(dev_ptr, &path_owned, "prepare_demand_process");
                }
                return e as isize;
            }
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
        pcb.args = args_ext;
        pcb.env = env_ext;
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
            mm_g.demand_aspace = prep.aspace;
            mm_g.set_pt::<A>(prep.child_pt);
            mm_g.user_stack_top = prep.user_stack_top;
            mm_g.user_stack_guard_va = prep.user_stack_guard_va;
        }
        st.processes.insert(child_pid, pcb);
        if !st.alloc_child_proc_slot(ChildProcRecord {
            pid: child_pid,
            parent_pid,
            exited: false,
            exit_code: 0,
        }) {
            let (removed_stdio, removed_extra) = reap_async_child_process(&mut st, child_pid);
            drop(st);
            release_removed_stdio_caps(child_pid, removed_stdio);
            release_removed_extra_caps(child_pid, removed_extra);
            log_spawn_ex_nomem::<P>(dev_ptr, &path_owned, "alloc_child_proc_slot");
            return Errno::NoMem as isize;
        }
        (
            child_pid,
            child_mm,
            prep.entry_va,
            prep.user_stack_top,
            prep.sched_profile,
            dev_ptr,
            path_owned,
        )
    };

    let stdio_slots = match dup_stdio_slots_for_child(
        child_pid,
        [desc.stdin_h, desc.stdout_h, desc.stderr_h],
    ) {
        Ok(s) => s,
        Err(e) => {
            let mut st = SYSCALL_STATE.lock();
            st.remove_child_proc_pid(child_pid);
            let (removed_stdio, removed_extra) = reap_async_child_process(&mut st, child_pid);
            drop(st);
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
                let mut st = SYSCALL_STATE.lock();
                if let Some(pcb) = st.processes.get_mut(&child_pid) {
                    pcb.stdio_slots = stdio_slots;
                }
                st.remove_child_proc_pid(child_pid);
                let (removed_stdio, removed_extra) = reap_async_child_process(&mut st, child_pid);
                drop(st);
                release_removed_stdio_caps(child_pid, removed_stdio);
                release_removed_extra_caps(child_pid, removed_extra);
                return e as isize;
            }
        }
    };
    {
        let mut st = SYSCALL_STATE.lock();
        if let Some(pcb) = st.processes.get_mut(&child_pid) {
            pcb.stdio_slots = stdio_slots;
            pcb.extra_fds = extra_fds;
        }
    }

    let spawn_res = {
        let mut sched = SCHEDULER.lock();
        sched.sync_from_sysconfig();
        let num_cores = sched.topology().num_cores().max(1);
        let all_cores_mask = if num_cores >= 64 {
            u64::MAX
        } else {
            (1u64 << num_cores) - 1
        };
        let quantum_ticks = sched.default_quantum_ticks();
        let res = sched.spawn_user_task::<A>(
            Some(Pid(child_pid)),
            false,
            128,
            quantum_ticks,
            all_cores_mask,
            Some(child_mm),
            entry_va,
            user_stack_top,
            0,
            0,
            user_thread_trampoline::<A>,
        );
        if let (Ok((_pid, tid)), Some(prof)) = (res, child_sched_prof) {
            sched.bind_sched_profile(tid, prof);
        }
        res
    };
    if spawn_res.is_err() {
        let mut st = SYSCALL_STATE.lock();
        st.remove_child_proc_pid(child_pid);
        let (removed_stdio, removed_extra) = reap_async_child_process(&mut st, child_pid);
        drop(st);
        release_removed_stdio_caps(child_pid, removed_stdio);
        release_removed_extra_caps(child_pid, removed_extra);
        log_spawn_ex_nomem::<P>(dev_ptr, &path_owned, "sched_spawn_user_task");
        return Errno::NoMem as isize;
    }
    child_pid as isize
}
