//! Process, scheduler, futex, core-lease, VMO, device/DMA, IPC channel, and timeline fence syscalls.

use crate::cap::{CHANNEL_MAX_CAPS, CHANNEL_MAX_MSG_BYTES, CapObject};
use crate::demand_elf::{DemandAddressSpace, DemandVma};
use crate::elf_audit::{self, StaticAuditReport};
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::SandboxContext;
use crate::sched::{CoreLease, KernelSchedCtx, Pid, TaskState, Tid};
use crate::state::{
    CHANNELS, ChildProcRecord, FaultHandlerConfig, SCHEDULER, SYSCALL_STATE, USER_VA_LIMIT,
    UserThreadRecord, ensure_current_tid_on, normalize_path, resolve_device_by_name,
    resolve_rel_path, valid_user_range,
};
use crate::syscall::sec_perm::{apply_persisted_grants_for_app, try_auto_consent_device};
use crate::user_elf::{self, USER_VA_MAX, USER_VA_MIN};
use alloc::boxed::Box;
use alloc::format;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};
use kernel_hal::{
    Arch, FrameAllocator, Iommu, MemoryType, PageFlags, PageSize, PageTable, PhysAddr,
    PlatformConsole, PlatformDevices, VirtAddr,
};
use runtime_abi::syscall::{
    CapId, CapRights, CoreLeaseRequest, DeviceId, DeviceRecord, DmaMappingInfo, Errno, PROT_R,
    PROT_W, PROT_X, SpawnExDesc,
};

pub(crate) fn handle_debug_write<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 4096) {
        return Errno::Inval as isize;
    }
    let bytes = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    if let Ok(s) = core::str::from_utf8(bytes) {
        let st = SYSCALL_STATE.lock();
        if st.devices_ptr != 0 {
            unsafe {
                let devs = &mut *(st.devices_ptr as *mut P);
                devs.write_console(s);
            }
        }
        return a1 as isize;
    }
    Errno::Inval as isize
}

pub(crate) fn handle_debug_read<A: Arch, P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a0, a1, 256) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(a0 as *mut u8, a1 as usize) };
    let blocking = a2 != 0;
    let st = SYSCALL_STATE.lock();
    if st.devices_ptr == 0 {
        return 0;
    }
    let devs = unsafe { &mut *(st.devices_ptr as *mut P) };
    loop {
        if let Some(b) = devs.read_console_byte() {
            out[0] = b;
            return 1;
        }
        if !blocking {
            return 0;
        }
        A::spin_hint();
    }
}

pub(crate) fn handle_task_exit<A: Arch>(a0: u64) -> ! {
    A::exit_userspace(a0 as isize)
}

pub(crate) fn handle_task_yield<A: Arch>() -> isize {
    let cpu_id = A::cpu_id().0 as u16;
    {
        let mut sched = SCHEDULER.lock();
        if cpu_id == 0 {
            sched.yield_current();
        } else {
            sched.yield_current_on(cpu_id);
        }
        let _ = sched.pick_next(cpu_id);
    }
    A::spin_hint();
    0
}

pub(crate) fn handle_sleep_ns<A: Arch>(a0: u64) -> isize {
    let cpu_id = A::cpu_id().0 as u16;
    let start_ticks = A::timer_ticks();
    let now_ns = start_ticks.saturating_mul(10_000_000);
    let wake_ns = now_ns.saturating_add(a0);
    let _ = ensure_current_tid_on(cpu_id);
    {
        let mut sched = SCHEDULER.lock();
        if cpu_id == 0 {
            sched.sleep_until(wake_ns);
        } else {
            sched.sleep_until_on(cpu_id, wake_ns);
        }
    }
    let needed_ticks = if a0 == 0 {
        0
    } else {
        a0.div_ceil(10_000_000).max(1)
    };
    let mut spins = 0u32;
    // CRITICAL: SYSCALL enters Ring 0 with IF=0 (FMASK clears IF on x86_64).
    // Re-enable IRQs around `halt_once()` so the LAPIC/GIC/PLIC timer interrupt
    // can actually wake the CPU instead of halting forever!
    A::enable_irqs();
    while A::timer_ticks().saturating_sub(start_ticks) < needed_ticks && spins < 1_000_000 {
        A::halt_once();
        spins += 1;
    }
    A::disable_irqs();
    {
        let mut sched = SCHEDULER.lock();
        let final_ns = A::timer_ticks()
            .saturating_mul(10_000_000)
            .max(wake_ns);
        let _ = sched.on_timer_tick(final_ns);
        let _ = sched.pick_next(cpu_id);
    }
    0
}

pub(crate) fn handle_task_spawn<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    if a3 > 0 && !valid_user_range(a2, a3, 128) {
        return Errno::Inval as isize;
    }
    let mut path_buf = [0u8; 64];
    let path_len = (a1 as usize).min(64);
    unsafe {
        core::ptr::copy_nonoverlapping(a0 as *const u8, path_buf.as_mut_ptr(), path_len);
    }
    let mut args_buf = [0u8; 128];
    let args_len = (a3 as usize).min(128);
    if args_len > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(a2 as *const u8, args_buf.as_mut_ptr(), args_len);
        }
    }
    let path_str = match core::str::from_utf8(&path_buf[..path_len])
        .ok()
        .and_then(normalize_path)
    {
        Some(p) => p,
        None => return Errno::Inval as isize,
    };

    let parent_pt = A::active_page_table();
    let saved_tls = A::get_user_tls();
    let (
        mut child_pt,
        img,
        saved_args,
        saved_args_len,
        saved_mmap,
        saved_sandbox,
        saved_app_id,
        saved_app_id_len,
        saved_audit,
        saved_has_manifest,
        saved_revoked,
    ) = {
        let mut st = SYSCALL_STATE.lock();
        let dev_ptr = st.devices_ptr;
        let alloc_ptr = st.alloc_ptr;
        let hhdm = st.hhdm_offset;
        if dev_ptr == 0 || alloc_ptr == 0 {
            return Errno::NoEnt as isize;
        }
        let Some((elf_size, _, _)) = st.dinofs.as_ref().and_then(|fs| fs.stat_file(path_str))
        else {
            return Errno::NoEnt as isize;
        };
        if elf_size == 0 || elf_size > 512 * 1024 {
            return Errno::Inval as isize;
        }
        let mut elf_bytes = alloc::vec![0u8; elf_size as usize];
        let read_ok = {
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            match (st.dinofs.as_ref(), devs.boot_block_mut()) {
                (Some(fs), Some(blk)) => fs.read_file(blk, path_str, &mut elf_bytes).is_ok(),
                _ => false,
            }
        };
        if !read_ok {
            return Errno::NoEnt as isize;
        }

        // Derive per-process SandboxContext + multi-arch ELF64 static analysis for /apps/*
        let mut child_app_id = [0u8; 24];
        let mut child_app_id_len = 0usize;
        let mut child_audit: Option<StaticAuditReport> = None;
        let mut child_has_manifest = true;
        let child_sandbox = if let Some(rest) = path_str.strip_prefix("apps/") {
            let app_id = rest.split('/').next().unwrap_or("");
            let nb = app_id.as_bytes();
            let n = nb.len().min(24);
            child_app_id[..n].copy_from_slice(&nb[..n]);
            child_app_id_len = n;

            let audit = elf_audit::analyze_elf64(&elf_bytes);
            child_audit = audit;

            let manifest_path = format!("apps/{}/manifest.toml", app_id);
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut ctx = if let Some(ref fs) = st.dinofs {
                let mut mbuf = [0u8; 1024];
                let mlen = devs
                    .boot_block_mut()
                    .and_then(|blk| fs.read_file(blk, &manifest_path, &mut mbuf).ok());
                if let Some(n) = mlen
                    && let Ok(toml) = core::str::from_utf8(&mbuf[..n])
                {
                    child_has_manifest = true;
                    SandboxContext::parse_manifest(toml, 1000, |d| resolve_device_by_name(devs, d))
                } else {
                    child_has_manifest = false;
                    let mut c = SandboxContext::parse_manifest("", 1000, |_| None);
                    let pfx = format!("apps/{}/", app_id);
                    c.add_path_prefix(&pfx);
                    c
                }
            } else {
                child_has_manifest = false;
                SandboxContext::parse_manifest("", 1000, |_| None)
            };
            if let Some(ref fs) = st.dinofs {
                apply_persisted_grants_for_app(fs, devs, app_id, &mut ctx);
            }
            if let Some(rep) = audit {
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[audit]    ELF64 static analysis app={} arch={} sites={} caps=[fs={} net={} dma={} gfx={} sec={}] dev_hints=0x{:x} risk={}/100 manifest={}",
                    app_id,
                    rep.arch_name(),
                    rep.syscall_sites,
                    rep.needs_fs,
                    rep.needs_net,
                    rep.needs_gpu_dma,
                    rep.needs_display_input,
                    rep.needs_security,
                    rep.dev_hints_mask,
                    rep.risk_score,
                    if child_has_manifest {
                        "yes"
                    } else {
                        "none(auto)"
                    }
                );
            }
            ctx
        } else if path_str == "services/userd" {
            let mut s = SandboxContext::for_service(1, "data/services/userd/", 0, false);
            s.add_path_prefix("config/");
            s.add_path_prefix("users/");
            s
        } else if path_str == "services/sessiond" {
            // Static ELF64 analysis + strict sandbox isolation: data stays in `data/services/sessiond/`,
            // while approved/denied permissions live exclusively in the system store (`data/services/userd/grants.db`).
            // Network starts DENIED (`allow_net = false`) until explicitly approved via kernel consent prompt!
            let app_id = "sessiond";
            child_app_id_len = app_id.len();
            child_app_id[..child_app_id_len].copy_from_slice(app_id.as_bytes());
            child_audit = elf_audit::analyze_elf64(&elf_bytes);
            child_has_manifest = false;
            let mut s = SandboxContext::for_service(2, "data/services/sessiond/", 0, false);
            s.consent_policy = crate::sandbox::ConsentPolicy::InteractivePromptRequired;
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            if let Some(ref fs) = st.dinofs {
                apply_persisted_grants_for_app(fs, devs, app_id, &mut s);
            }
            s
        } else {
            SandboxContext::unrestricted_root()
        };

        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        let Ok(mut child_pt) = parent_pt.clone_kernel_half(alloc) else {
            return Errno::NoMem as isize;
        };
        let Ok(img) = user_elf::load_user_elf::<A, _>(&elf_bytes, hhdm, &mut child_pt, alloc) else {
            let _ = child_pt.reclaim_lower_half(alloc);
            return Errno::Inval as isize;
        };
        let old_args = st.proc_args;
        let old_len = st.proc_args_len;
        let old_mmap = st.next_user_mmap_va;
        let old_sandbox = st.active_sandbox;
        let old_app_id = st.active_app_id;
        let old_app_id_len = st.active_app_id_len;
        let old_audit = st.active_audit;
        let old_has_manifest = st.active_has_manifest;
        let old_revoked = st.active_revoked;
        st.proc_args = args_buf;
        st.proc_args_len = args_len;
        st.next_user_mmap_va = 0x1000_0000;
        st.active_sandbox = child_sandbox;
        st.active_app_id = child_app_id;
        st.active_app_id_len = child_app_id_len;
        st.active_audit = child_audit;
        st.active_has_manifest = child_has_manifest;
        st.active_revoked = false;
        (
            child_pt,
            img,
            old_args,
            old_len,
            old_mmap,
            old_sandbox,
            old_app_id,
            old_app_id_len,
            old_audit,
            old_has_manifest,
            old_revoked,
        )
    };

    A::set_user_tls(0);
    child_pt.activate();
    let exit_code = unsafe { A::enter_userspace(img.entry_va, img.user_stack_top) };
    parent_pt.activate();
    A::set_user_tls(saved_tls);

    {
        let mut st = SYSCALL_STATE.lock();
        st.proc_args = saved_args;
        st.proc_args_len = saved_args_len;
        st.next_user_mmap_va = saved_mmap;
        st.active_sandbox = saved_sandbox;
        st.active_app_id = saved_app_id;
        st.active_app_id_len = saved_app_id_len;
        st.active_audit = saved_audit;
        st.active_has_manifest = saved_has_manifest;
        st.active_revoked = saved_revoked;
        if st.alloc_ptr != 0 {
            st.reclaim_all_dma_staging(A::PAGE_SIZE);
            let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
            let freed = child_pt.reclaim_lower_half(alloc);
            st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
        }
    }
    exit_code
}

pub(crate) fn handle_proc_set_tls<A: Arch>(a0: u64) -> isize {
    A::set_user_tls(a0);
    0
}

pub(crate) fn handle_proc_get_tls<A: Arch>() -> isize {
    A::get_user_tls() as isize
}

pub(crate) fn handle_futex_wait<A: Arch>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, 4, 4) || (a0 & 3) != 0 {
        return Errno::Inval as isize;
    }
    let word = unsafe { &*(a0 as *const AtomicU32) };
    let current_val = word.load(Ordering::Acquire);
    let expected_val = a1 as u32;
    let cpu_id = A::cpu_id().0 as u16;
    let tid = ensure_current_tid_on(cpu_id);
    let blocked = {
        let mut sched = SCHEDULER.lock();
        match sched.futex_wait(tid, a0, current_val, expected_val) {
            Ok(b) => b,
            Err(_) => return Errno::Inval as isize,
        }
    };
    if !blocked {
        return Errno::Again as isize;
    }
    A::spin_hint();
    0
}

pub(crate) fn handle_futex_wake(a0: u64, a1: u64) -> isize {
    if a0 == 0 || (a0 & 3) != 0 {
        return Errno::Inval as isize;
    }
    let max_wake = a1 as usize;
    let woken = SCHEDULER.lock().futex_wake(a0, max_wake);
    let mut st = SYSCALL_STATE.lock();
    st.futex_wakes = st.futex_wakes.saturating_add(woken as u64);
    woken as isize
}

pub(crate) fn handle_proc_get_args(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 256) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    let n = st.proc_args_len.min(a1 as usize);
    if n > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(st.proc_args.as_ptr(), a0 as *mut u8, n);
        }
    }
    n as isize
}

pub(crate) fn handle_clock_now_ns<A: Arch>() -> isize {
    (A::timer_ticks().saturating_mul(10_000_000)) as isize
}

pub(crate) fn handle_vmo_create<A: Arch>(a0: u64) -> isize {
    let pages = (a0 as usize).div_ceil(A::PAGE_SIZE).max(1);
    let mut st = SYSCALL_STATE.lock();
    if !st
        .active_sandbox
        .allows_vmo_bytes((pages * A::PAGE_SIZE) as u64)
    {
        return Errno::Perm as isize;
    }
    if st.alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }
    let phys = unsafe {
        let alloc = &mut *(st.alloc_ptr as *mut BitmapFrameAllocator);
        match alloc.alloc_contiguous(pages) {
            Some(p) => p.as_u64(),
            None => return Errno::NoMem as isize,
        }
    };
    match st.caps.insert(
        CapObject::Vmo {
            phys_base: phys,
            size_bytes: (pages * A::PAGE_SIZE) as u64,
        },
        CapRights(
            CapRights::READ.0 | CapRights::WRITE.0 | CapRights::MAP.0 | CapRights::DMA.0,
        ),
    ) {
        Some(cap_id) => cap_id.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_vmo_map<A: Arch>(a0: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    if alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }
    let (phys_base, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::MAP) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let ps = A::PAGE_SIZE as u64;
    let pages = (size_bytes as usize).div_ceil(A::PAGE_SIZE).max(1);
    let va_base = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
    let mut pt = A::active_page_table();
    let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
    let flags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };
    for p in 0..pages {
        let pa = phys_base + (p as u64) * ps;
        unsafe {
            A::fast_zero((hhdm + pa) as *mut u8, A::PAGE_SIZE);
        }
        if pt
            .map(
                VirtAddr::new(va_base + (p as u64) * ps),
                PhysAddr::new(pa),
                flags,
                PageSize::Base,
                alloc,
            )
            .is_err()
        {
            return Errno::NoMem as isize;
        }
    }
    st.next_user_mmap_va = va_base + (pages as u64) * ps;
    va_base as isize
}

pub(crate) fn handle_vmo_unmap<A: Arch>(a0: u64, a1: u64) -> isize {
    let va = a0;
    let len = a1;
    if !valid_user_range(va, len, 64 * 1024 * 1024) {
        return Errno::Inval as isize;
    }
    let ps = A::PAGE_SIZE as u64;
    let pages = (len as usize).div_ceil(A::PAGE_SIZE);
    let aligned_va = va & !(ps - 1);
    let mut pt = A::active_page_table();
    let mut st = SYSCALL_STATE.lock();
    let alloc_ptr = st.alloc_ptr;
    let mut freed = 0usize;
    for p in 0..pages {
        let page_va = VirtAddr::new(aligned_va + (p as u64) * ps);
        if let Ok(phys) = pt.unmap(page_va) {
            A::PageTable::flush_page_local(page_va);
            if alloc_ptr != 0 {
                let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
                alloc.dealloc_frame(phys);
                freed += 1;
            }
        }
    }
    st.demand_aspace
        .remove_range(aligned_va, aligned_va.saturating_add((pages as u64) * ps));
    st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
    0
}

/// `SyscallNr::TaskWait` (`a0 = pid`, or `0` for any exited child) -> returns reaped exit code.
pub(crate) fn handle_task_wait(a0: u64) -> isize {
    let target_pid = a0 as u32;
    {
        let mut st = SYSCALL_STATE.lock();
        if target_pid == 0 {
            let mut found_running = false;
            for slot in st.child_procs.iter_mut() {
                if let Some(rec) = *slot {
                    if rec.exited {
                        *slot = None;
                        return rec.exit_code;
                    }
                    found_running = true;
                }
            }
            if found_running {
                return Errno::Again as isize;
            }
        } else {
            for slot in st.child_procs.iter_mut() {
                if let Some(rec) = *slot
                    && rec.pid == target_pid
                {
                    if rec.exited {
                        *slot = None;
                        return rec.exit_code;
                    }
                    // Check if the scheduler already marked this PID exited.
                    if let Some(code) = SCHEDULER.lock().wait_pid(Pid(target_pid)) {
                        *slot = None;
                        return code;
                    }
                    return Errno::Again as isize;
                }
            }
        }
    }

    if target_pid != 0 {
        let mut sched = SCHEDULER.lock();
        if let Some(code) = sched.wait_pid(Pid(target_pid)) {
            return code;
        }
        if sched.find_by_pid(Pid(target_pid)).is_some() {
            return Errno::Again as isize;
        }
    }
    Errno::NoEnt as isize
}

/// `SyscallNr::ThreadCreate` (`a0 = entry_pc`, `a1 = stack_top`, `a2 = tls_ptr`, `a3 = arg`)
/// Creates a shared-address-space thread in the kernel scheduler and thread table -> returns `tid`.
pub(crate) fn handle_thread_create<A: Arch>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let entry_pc = a0;
    let stack_top = a1;
    let tls_ptr = a2;
    let arg = a3;

    if entry_pc < USER_VA_MIN
        || entry_pc >= USER_VA_LIMIT
        || stack_top < USER_VA_MIN
        || stack_top >= USER_VA_LIMIT
        || tls_ptr >= USER_VA_LIMIT
    {
        return Errno::Inval as isize;
    }

    // Reserve a thread slot first so we never leak a scheduler task if the thread table is full.
    let slot_idx = {
        let st = SYSCALL_STATE.lock();
        match st.threads.iter().position(|s| s.is_none()) {
            Some(i) => i,
            None => return Errno::NoMem as isize,
        }
    };

    let cpu_mask = 1u64 << (A::cpu_id().0 as usize).min(63);
    let sched_tid = {
        let mut sched = SCHEDULER.lock();
        let pid = match sched.spawn_task(
            128,
            crate::sched::DEFAULT_QUANTUM_TICKS,
            cpu_mask,
            KernelSchedCtx {
                entry_va: entry_pc,
                stack_top,
                arg: arg as usize,
            },
        ) {
            Ok(p) => p,
            Err(_) => return Errno::NoMem as isize,
        };
        let idx = sched.find_by_pid(pid).unwrap();
        let tcb = sched.task_mut(idx).unwrap();
        tcb.user_tls = tls_ptr;
        tcb.tid.0
    };

    let mut st = SYSCALL_STATE.lock();
    let target_slot = if st.threads[slot_idx].is_none() {
        Some(slot_idx)
    } else {
        st.threads.iter().position(|s| s.is_none())
    };
    let Some(idx) = target_slot else {
        return Errno::NoMem as isize;
    };
    st.threads[idx] = Some(UserThreadRecord {
        tid: sched_tid,
        entry_pc,
        stack_top,
        tls_ptr,
        arg,
        exited: false,
        exit_value: 0,
    });
    sched_tid as isize
}

/// `SyscallNr::ThreadJoin` (`a0 = tid`) -> reaps exited thread and returns its exit value.
pub(crate) fn handle_thread_join(a0: u64) -> isize {
    let tid = a0 as u32;
    if tid == 0 {
        return Errno::Inval as isize;
    }

    // Check scheduler state first (in case the thread exited via the scheduler).
    let sched_exit = {
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.find_by_tid(Tid(tid)) {
            let tcb = sched.task(idx).unwrap();
            if let TaskState::Exited(_) = tcb.state {
                let pid = tcb.pid;
                sched.wait_pid(pid)
            } else {
                None
            }
        } else {
            None
        }
    };

    let mut st = SYSCALL_STATE.lock();
    for slot in st.threads.iter_mut() {
        if let Some(rec) = *slot
            && rec.tid == tid
        {
            if let Some(code) = sched_exit {
                *slot = None;
                return code;
            }
            if rec.exited {
                let val = rec.exit_value;
                *slot = None;
                // Reap any corresponding scheduler TCB if present.
                let mut sched = SCHEDULER.lock();
                if let Some(idx) = sched.find_by_tid(Tid(tid)) {
                    let pid = sched.task(idx).unwrap().pid;
                    let _ = sched.wait_pid(pid);
                }
                return val;
            }
            return Errno::Again as isize;
        }
    }

    if let Some(code) = sched_exit {
        return code;
    }
    Errno::NoEnt as isize
}

/// `SyscallNr::VmoMapFile` (`a0 = file_handle`, `a1 = file_offset`, `a2 = len`, `a3 = prot_flags`,
/// `a4 = hint_va`) -> registers a W^X-checked file-backed [`DemandVma`] and maps its backing pages.
pub(crate) fn handle_vmo_map_file<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> isize {
    let file_cap = CapId(a0 as u32);
    let file_offset = a1;
    let len = a2;
    let prot = a3 as u32;
    let hint_va = a4;

    if len == 0 || len > 64 * 1024 * 1024 {
        return Errno::Inval as isize;
    }
    if prot == 0 || (prot & !(PROT_R | PROT_W | PROT_X)) != 0 {
        return Errno::Inval as isize;
    }
    // Strict W^X enforcement: never permit writable + executable file mappings!
    if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
        return Errno::Perm as isize;
    }

    let ps = A::PAGE_SIZE as u64;
    let pages = (len as usize).div_ceil(A::PAGE_SIZE).max(1);
    let mapped_len = (pages as u64).saturating_mul(ps);

    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_vmo_bytes(mapped_len) {
        return Errno::Perm as isize;
    }
    let (name_arr, name_len) = match st.caps.get(file_cap, CapRights::READ) {
        Some(entry) => match entry.object {
            CapObject::File { name, name_len, .. } => (name, name_len as usize),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let Ok(name) = core::str::from_utf8(&name_arr[..name_len]) else {
        return Errno::Inval as isize;
    };
    let alloc_ptr = st.alloc_ptr;
    let dev_ptr = st.devices_ptr;
    let hhdm = st.hhdm_offset;
    if alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }

    let va_base = if hint_va != 0 {
        if (hint_va & (ps - 1)) != 0
            || hint_va < USER_VA_MIN
            || hint_va.checked_add(mapped_len).is_none_or(|e| e > USER_VA_MAX)
        {
            return Errno::Inval as isize;
        }
        if st.demand_aspace.overlaps(hint_va, hint_va + mapped_len) {
            return Errno::Busy as isize;
        }
        hint_va
    } else {
        let mut cand = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
        while st.demand_aspace.overlaps(cand, cand.saturating_add(mapped_len)) {
            cand = cand.saturating_add(ps);
            if cand.checked_add(mapped_len).is_none_or(|e| e > USER_VA_MAX) {
                return Errno::NoMem as isize;
            }
        }
        if cand < USER_VA_MIN || cand.checked_add(mapped_len).is_none_or(|e| e > USER_VA_MAX) {
            return Errno::NoMem as isize;
        }
        cand
    };

    let file_total = st
        .dinofs
        .as_ref()
        .and_then(|fs| fs.stat_file(name))
        .map(|(sz, _, _)| sz)
        .unwrap_or(0);
    let vma_file_size = file_total.saturating_sub(file_offset).min(len);
    let vma = DemandVma::new_aligned(
        va_base,
        va_base + mapped_len,
        file_offset,
        vma_file_size,
        len,
        prot,
        file_cap.0,
    );
    if let Err(errno) = st.demand_aspace.add_vma(vma) {
        return errno as isize;
    }

    let page_flags = vma.to_page_flags();
    let mut pt = A::active_page_table();
    let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
    let mut mapped_so_far = 0usize;

    for p in 0..pages {
        let Some(pa) = alloc.alloc_frame() else {
            for r in 0..mapped_so_far {
                let rva = VirtAddr::new(va_base + (r as u64) * ps);
                if let Ok(rpa) = pt.unmap(rva) {
                    alloc.dealloc_frame(rpa);
                }
            }
            st.demand_aspace.remove_range(va_base, va_base + mapped_len);
            return Errno::NoMem as isize;
        };
        let frame_ptr = (hhdm + pa.as_u64()) as *mut u8;
        unsafe { A::fast_zero(frame_ptr, A::PAGE_SIZE) };

        let page_off = (p as u64) * ps;
        if page_off < vma_file_size
            && dev_ptr != 0
            && let Some(ref fs) = st.dinofs
        {
            let want = ((vma_file_size - page_off) as usize).min(A::PAGE_SIZE);
            let dst_slice = unsafe { core::slice::from_raw_parts_mut(frame_ptr, want) };
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            if let Some(blk) = devs.boot_block_mut() {
                let _ = fs.read_file_range(blk, name, (file_offset + page_off) as usize, dst_slice);
            }
        }

        if pt
            .map(
                VirtAddr::new(va_base + page_off),
                pa,
                page_flags,
                PageSize::Base,
                alloc,
            )
            .is_err()
        {
            alloc.dealloc_frame(pa);
            for r in 0..mapped_so_far {
                let rva = VirtAddr::new(va_base + (r as u64) * ps);
                if let Ok(rpa) = pt.unmap(rva) {
                    alloc.dealloc_frame(rpa);
                }
            }
            st.demand_aspace.remove_range(va_base, va_base + mapped_len);
            return Errno::NoMem as isize;
        }
        mapped_so_far += 1;
    }

    if hint_va == 0 {
        st.next_user_mmap_va = va_base + mapped_len;
    }
    va_base as isize
}

/// `SyscallNr::TaskSpawnEx` (`a0 = *const SpawnExDesc`)
/// Modern fork-free process spawn wiring argv, envp, and redirected stdio handles, returning
/// the new child `pid` (reapable via `SyscallNr::TaskWait`).
pub(crate) fn handle_task_spawn_ex<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    let desc_size = core::mem::size_of::<SpawnExDesc>() as u64;
    if !valid_user_range(a0, desc_size, 256) {
        return Errno::Inval as isize;
    }
    let desc = unsafe { core::ptr::read_unaligned(a0 as *const SpawnExDesc) };

    if desc.path_len == 0 || !valid_user_range(desc.path_ptr, desc.path_len, 64) {
        return Errno::Inval as isize;
    }
    if desc.argv_len > 0 && !valid_user_range(desc.argv_ptr, desc.argv_len, 128) {
        return Errno::Inval as isize;
    }
    if desc.envp_len > 0 && !valid_user_range(desc.envp_ptr, desc.envp_len, 256) {
        return Errno::Inval as isize;
    }

    let mut path_buf = [0u8; 64];
    let path_len = (desc.path_len as usize).min(64);
    unsafe {
        core::ptr::copy_nonoverlapping(desc.path_ptr as *const u8, path_buf.as_mut_ptr(), path_len);
    }
    let mut args_buf = [0u8; 128];
    let args_len = (desc.argv_len as usize).min(128);
    if args_len > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                desc.argv_ptr as *const u8,
                args_buf.as_mut_ptr(),
                args_len,
            );
        }
    }
    let mut env_buf = [0u8; 256];
    let env_len = (desc.envp_len as usize).min(256);
    if env_len > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                desc.envp_ptr as *const u8,
                env_buf.as_mut_ptr(),
                env_len,
            );
        }
    }
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..path_len]) else {
        return Errno::Inval as isize;
    };

    let parent_pt = A::active_page_table();
    let saved_tls = A::get_user_tls();

    let (
        mut child_pt,
        img,
        child_pid,
        saved_args,
        saved_args_len,
        saved_env,
        saved_env_len,
        saved_stdio,
        saved_mmap,
        saved_aspace,
        saved_fault_handler,
        saved_sandbox,
        saved_app_id,
        saved_app_id_len,
        saved_audit,
        saved_has_manifest,
        saved_revoked,
    ) = {
        let mut st = SYSCALL_STATE.lock();

        // Validate redirected stdio handles (0 or u32::MAX means inherit default console).
        for h in [desc.stdin_h, desc.stdout_h, desc.stderr_h] {
            if h != 0 && h != u32::MAX && st.caps.get(CapId(h), CapRights::NONE).is_none() {
                return Errno::BadCap as isize;
            }
        }
        if !st.child_procs.iter().any(|s| s.is_none()) {
            return Errno::NoMem as isize;
        }

        let mut rel_path_buf = [0u8; 48];
        let cwd_str = core::str::from_utf8(&st.cwd[..st.cwd_len]).unwrap_or("/");
        let Some(rel_len) = resolve_rel_path(cwd_str, raw_path, &mut rel_path_buf) else {
            return Errno::Inval as isize;
        };
        let Ok(path_str) = core::str::from_utf8(&rel_path_buf[..rel_len]) else {
            return Errno::Inval as isize;
        };

        let dev_ptr = st.devices_ptr;
        let alloc_ptr = st.alloc_ptr;
        let hhdm = st.hhdm_offset;
        if dev_ptr == 0 || alloc_ptr == 0 {
            return Errno::NoEnt as isize;
        }
        let Some((elf_size, _, _)) = st.dinofs.as_ref().and_then(|fs| fs.stat_file(path_str))
        else {
            return Errno::NoEnt as isize;
        };
        if elf_size == 0 || elf_size > 512 * 1024 {
            return Errno::Inval as isize;
        }
        let mut elf_bytes = alloc::vec![0u8; elf_size as usize];
        let read_ok = {
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            match (st.dinofs.as_ref(), devs.boot_block_mut()) {
                (Some(fs), Some(blk)) => fs.read_file(blk, path_str, &mut elf_bytes).is_ok(),
                _ => false,
            }
        };
        if !read_ok {
            return Errno::NoEnt as isize;
        }

        let mut child_app_id = [0u8; 24];
        let mut child_app_id_len = 0usize;
        let mut child_audit: Option<StaticAuditReport> = None;
        let mut child_has_manifest = true;
        let child_sandbox = if let Some(rest) = path_str.strip_prefix("apps/") {
            let app_id = rest.split('/').next().unwrap_or("");
            let nb = app_id.as_bytes();
            let n = nb.len().min(24);
            child_app_id[..n].copy_from_slice(&nb[..n]);
            child_app_id_len = n;
            child_audit = elf_audit::analyze_elf64(&elf_bytes);
            let manifest_path = format!("apps/{}/manifest.toml", app_id);
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut ctx = if let Some(ref fs) = st.dinofs {
                let mut mbuf = [0u8; 1024];
                let mlen = devs
                    .boot_block_mut()
                    .and_then(|blk| fs.read_file(blk, &manifest_path, &mut mbuf).ok());
                if let Some(n) = mlen
                    && let Ok(toml) = core::str::from_utf8(&mbuf[..n])
                {
                    child_has_manifest = true;
                    SandboxContext::parse_manifest(toml, 1000, |d| resolve_device_by_name(devs, d))
                } else {
                    child_has_manifest = false;
                    let mut c = SandboxContext::parse_manifest("", 1000, |_| None);
                    let pfx = format!("apps/{}/", app_id);
                    c.add_path_prefix(&pfx);
                    c
                }
            } else {
                child_has_manifest = false;
                SandboxContext::parse_manifest("", 1000, |_| None)
            };
            if let Some(ref fs) = st.dinofs {
                apply_persisted_grants_for_app(fs, devs, app_id, &mut ctx);
            }
            ctx
        } else {
            SandboxContext::unrestricted_root()
        };

        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        let Ok(mut child_pt) = parent_pt.clone_kernel_half(alloc) else {
            return Errno::NoMem as isize;
        };
        let Ok(img) = user_elf::load_user_elf::<A, _>(&elf_bytes, hhdm, &mut child_pt, alloc) else {
            let _ = child_pt.reclaim_lower_half(alloc);
            return Errno::Inval as isize;
        };

        let child_pid = st.next_child_pid;
        st.next_child_pid = st.next_child_pid.wrapping_add(1).max(2);

        let old_args = st.proc_args;
        let old_args_len = st.proc_args_len;
        let old_env = st.proc_env;
        let old_env_len = st.proc_env_len;
        let old_stdio = st.stdio_handles;
        let old_mmap = st.next_user_mmap_va;
        let old_aspace = Box::new(core::mem::replace(
            &mut st.demand_aspace,
            DemandAddressSpace::new(),
        ));
        let old_fault = st.fault_handler.take();
        let old_sandbox = st.active_sandbox;
        let old_app_id = st.active_app_id;
        let old_app_id_len = st.active_app_id_len;
        let old_audit = st.active_audit;
        let old_has_manifest = st.active_has_manifest;
        let old_revoked = st.active_revoked;

        st.proc_args = args_buf;
        st.proc_args_len = args_len;
        st.proc_env = env_buf;
        st.proc_env_len = env_len;
        st.stdio_handles = [desc.stdin_h, desc.stdout_h, desc.stderr_h];
        st.next_user_mmap_va = 0x1000_0000;
        st.active_sandbox = child_sandbox;
        st.active_app_id = child_app_id;
        st.active_app_id_len = child_app_id_len;
        st.active_audit = child_audit;
        st.active_has_manifest = child_has_manifest;
        st.active_revoked = false;

        (
            child_pt,
            img,
            child_pid,
            old_args,
            old_args_len,
            old_env,
            old_env_len,
            old_stdio,
            old_mmap,
            old_aspace,
            old_fault,
            old_sandbox,
            old_app_id,
            old_app_id_len,
            old_audit,
            old_has_manifest,
            old_revoked,
        )
    };

    A::set_user_tls(0);
    child_pt.activate();
    let exit_code = unsafe { A::enter_userspace(img.entry_va, img.user_stack_top) };
    parent_pt.activate();
    A::set_user_tls(saved_tls);

    {
        let mut st = SYSCALL_STATE.lock();
        st.proc_args = saved_args;
        st.proc_args_len = saved_args_len;
        st.proc_env = saved_env;
        st.proc_env_len = saved_env_len;
        st.stdio_handles = saved_stdio;
        st.next_user_mmap_va = saved_mmap;
        st.demand_aspace = *saved_aspace;
        st.fault_handler = saved_fault_handler;
        st.active_sandbox = saved_sandbox;
        st.active_app_id = saved_app_id;
        st.active_app_id_len = saved_app_id_len;
        st.active_audit = saved_audit;
        st.active_has_manifest = saved_has_manifest;
        st.active_revoked = saved_revoked;
        if st.alloc_ptr != 0 {
            st.reclaim_all_dma_staging(A::PAGE_SIZE);
            let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
            let freed = child_pt.reclaim_lower_half(alloc);
            st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
        }
        for slot in st.child_procs.iter_mut() {
            if slot.is_none() {
                *slot = Some(ChildProcRecord {
                    pid: child_pid,
                    exited: true,
                    exit_code,
                });
                break;
            }
        }
    }
    child_pid as isize
}

/// `SyscallNr::FaultHandlerRegister` (`a0 = handler_va`, `a1 = alt_stack_top`, `a2 = fault_mask`)
/// Registers or clears (`a0 == 0`) the structured userspace fault/signal trampoline.
/// Returns the previously registered `handler_va` (`0` if none).
pub(crate) fn handle_fault_handler_register(a0: u64, a1: u64, a2: u64) -> isize {
    let handler_va = a0;
    let alt_stack_top = a1;
    let fault_mask = a2;

    if handler_va != 0 && (handler_va < USER_VA_MIN || handler_va >= USER_VA_LIMIT) {
        return Errno::Inval as isize;
    }
    if alt_stack_top != 0 && (alt_stack_top < USER_VA_MIN || alt_stack_top >= USER_VA_LIMIT) {
        return Errno::Inval as isize;
    }

    let mut st = SYSCALL_STATE.lock();
    let prev = st.fault_handler.map(|c| c.handler_va).unwrap_or(0);
    if handler_va == 0 {
        st.fault_handler = None;
    } else {
        st.fault_handler = Some(FaultHandlerConfig {
            handler_va,
            alt_stack_top,
            fault_mask: if fault_mask == 0 { u64::MAX } else { fault_mask },
        });
    }
    prev as isize
}

pub(crate) fn handle_vmo_pin_dma(a0: u64, a1: u64) -> isize {
    // a0 = vmo_cap, a1 = optional device_id (0 = direct physical address, non-zero = IOMMU IOVA)
    let mut st = SYSCALL_STATE.lock();
    let (phys_base, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::DMA) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    if a1 != 0 {
        let dev_id = DeviceId(a1 as u32);
        if !st.active_sandbox.allows_device(dev_id) {
            return Errno::Perm as isize;
        }
        let aligned_size = (size_bytes + 4095) & !4095;
        let iova = ((dev_id.0 as u64) << 36) | (st.next_dma_iova & 0xF_FFFF_FFFF);
        st.next_dma_iova = st.next_dma_iova.saturating_add(aligned_size);
        let _ = st.iommu.map_dma(
            dev_id.0,
            iova,
            PhysAddr::new(phys_base),
            aligned_size as usize,
            true,
        );
        st.iommu.flush_iotlb(dev_id.0);
        iova as isize
    } else {
        phys_base as isize
    }
}

pub(crate) fn handle_dev_list<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let max_count = (a1 as usize).min(32);
    let byte_len = (max_count * core::mem::size_of::<DeviceRecord>()) as u64;
    if max_count == 0 || !valid_user_range(a0, byte_len, 8192) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    if st.devices_ptr == 0 {
        return 0;
    }
    let devs = unsafe { &*(st.devices_ptr as *const P) };
    let tbl = devs.device_table();
    let n = tbl.len().min(max_count);
    for (i, rec) in tbl.iter().take(n).enumerate() {
        unsafe {
            core::ptr::write_unaligned((a0 as *mut DeviceRecord).add(i), *rec);
        }
    }
    n as isize
}

pub(crate) fn handle_dev_lookup<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(query) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let st = SYSCALL_STATE.lock();
    if st.devices_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &*(st.devices_ptr as *const P) };
    for rec in devs.device_table() {
        let nlen = rec.name.iter().position(|&b| b == 0).unwrap_or(rec.name.len());
        let name = core::str::from_utf8(&rec.name[..nlen]).unwrap_or("");
        let mlen = rec
            .mount_or_iface
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(rec.mount_or_iface.len());
        let mount = core::str::from_utf8(&rec.mount_or_iface[..mlen]).unwrap_or("");
        if name == query || (!mount.is_empty() && mount == query) {
            return rec.id.0 as isize;
        }
    }
    Errno::NoEnt as isize
}

pub(crate) fn handle_dma_map<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    // a0 = vmo_cap, a1 = device_id, a2 = access, a3 = &mut DmaMappingInfo
    if !valid_user_range(a3, core::mem::size_of::<DmaMappingInfo>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let target_id = DeviceId(a1 as u32);
    let access = a2 as u32;
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_device(target_id)
        && !try_auto_consent_device::<P>(&mut st, target_id)
    {
        return Errno::Perm as isize;
    }
    if st.devices_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let dev_class = {
        let devs = unsafe { &*(st.devices_ptr as *const P) };
        match devs.device_table().iter().find(|r| r.id == target_id) {
            Some(r) => r.class,
            None => return Errno::NoEnt as isize,
        }
    };
    let (vmo_phys, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::DMA) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let (dev_iova, path_kind) = if dev_class == 3 {
        // GPU target: map through Ring-0 AccelEngine (UAT / GPUVM / ReBAR)
        let Some(ref mut accel) = st.accel else {
            return Errno::NoEnt as isize;
        };
        let Ok(iova) = accel.map_vmo(
            PhysAddr::new(vmo_phys),
            size_bytes as usize,
            (access & 2) != 0,
        ) else {
            return Errno::NoMem as isize;
        };
        let pk = if accel.info().unified_memory {
            0
        } else if accel.info().rebar_supported {
            1
        } else {
            2
        };
        (iova, pk)
    } else {
        // Storage / NIC / NPU target: IOMMU/DART IOVA allocation over same physical frames
        let iova = ((target_id.0 as u64) << 36) | (st.next_dma_iova & 0xF_FFFF_FFFF);
        st.next_dma_iova += (size_bytes + 4095) & !4095;
        (iova, 0)
    };
    let _ = st.iommu.map_dma(
        target_id.0,
        dev_iova,
        PhysAddr::new(vmo_phys),
        size_bytes as usize,
        (access & 2) != 0,
    );
    st.iommu.flush_iotlb(target_id.0);
    let Some(dma_cap) = st.caps.insert(
        CapObject::DmaMapping {
            vmo_phys,
            size_bytes,
            device_id: target_id,
            dev_iova,
            access,
            path_kind,
        },
        CapRights(CapRights::DMA.0 | CapRights::MAP.0),
    ) else {
        return Errno::NoMem as isize;
    };
    let info = DmaMappingInfo {
        dma_cap,
        device_id: target_id,
        path_kind,
        access,
        dev_iova,
        size_bytes,
    };
    unsafe { core::ptr::write_unaligned(a3 as *mut DmaMappingInfo, info) };
    0
}

pub(crate) fn handle_dma_remap<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    // Zero-copy in-place retargeting of the exact same physical VMO frames to a new DeviceId!
    // a0 = dma_cap, a1 = new_device_id, a2 = new_access, a3 = &mut DmaMappingInfo
    if !valid_user_range(a3, core::mem::size_of::<DmaMappingInfo>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let new_id = DeviceId(a1 as u32);
    let new_access = a2 as u32;
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_device(new_id) && !try_auto_consent_device::<P>(&mut st, new_id) {
        return Errno::Perm as isize;
    }
    if st.devices_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let dev_class = {
        let devs = unsafe { &*(st.devices_ptr as *const P) };
        match devs.device_table().iter().find(|r| r.id == new_id) {
            Some(r) => r.class,
            None => return Errno::NoEnt as isize,
        }
    };
    let (vmo_phys, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::DMA) {
        Some(e) => match e.object {
            CapObject::DmaMapping {
                vmo_phys,
                size_bytes,
                ..
            } => (vmo_phys, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let (new_iova, path_kind) = if dev_class == 3 {
        let Some(ref mut accel) = st.accel else {
            return Errno::NoEnt as isize;
        };
        let Ok(iova) = accel.map_vmo(
            PhysAddr::new(vmo_phys),
            size_bytes as usize,
            (new_access & 2) != 0,
        ) else {
            return Errno::NoMem as isize;
        };
        (iova, if accel.info().unified_memory { 0 } else { 1 })
    } else {
        let iova = ((new_id.0 as u64) << 36) | (st.next_dma_iova & 0xF_FFFF_FFFF);
        st.next_dma_iova += (size_bytes + 4095) & !4095;
        (iova, 0)
    };
    let _ = st.iommu.map_dma(
        new_id.0,
        new_iova,
        PhysAddr::new(vmo_phys),
        size_bytes as usize,
        (new_access & 2) != 0,
    );
    st.iommu.flush_iotlb(new_id.0);
    if let Some(entry) = st.caps.get_mut(CapId(a0 as u32), CapRights::DMA) {
        entry.object = CapObject::DmaMapping {
            vmo_phys,
            size_bytes,
            device_id: new_id,
            dev_iova: new_iova,
            access: new_access,
            path_kind,
        };
    }
    let info = DmaMappingInfo {
        dma_cap: CapId(a0 as u32),
        device_id: new_id,
        path_kind,
        access: new_access,
        dev_iova: new_iova,
        size_bytes,
    };
    unsafe { core::ptr::write_unaligned(a3 as *mut DmaMappingInfo, info) };
    0
}

pub(crate) fn handle_dma_unmap(a0: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    if let Some(removed) = st.caps.remove(CapId(a0 as u32)) {
        if let CapObject::DmaMapping {
            device_id,
            dev_iova,
            size_bytes,
            ..
        } = removed.object
        {
            let _ = st
                .iommu
                .unmap_dma(device_id.0, dev_iova, size_bytes as usize);
            st.iommu.flush_iotlb(device_id.0);
        }
        0
    } else {
        Errno::BadCap as isize
    }
}

pub(crate) fn handle_channel_create(a0: u64) -> isize {
    // Optional a0 = &mut u32 out_peer_cap; returns self CapId.
    if a0 != 0 && !valid_user_range(a0, 4, 4) {
        return Errno::Inval as isize;
    }
    let channel_id = match CHANNELS.lock().create_channel() {
        Ok(id) => id,
        Err(e) => return e.to_errno() as isize,
    };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
    let mut st = SYSCALL_STATE.lock();
    let Some(cap_a) = st.caps.insert(CapObject::Channel { channel_id }, rights) else {
        let mut chs = CHANNELS.lock();
        let _ = chs.close(channel_id);
        let _ = chs.close(channel_id);
        return Errno::NoMem as isize;
    };
    if a0 != 0 {
        let Some(cap_b) = st.caps.insert(CapObject::Channel { channel_id }, rights) else {
            let _ = st.caps.remove(cap_a);
            let mut chs = CHANNELS.lock();
            let _ = chs.close(channel_id);
            let _ = chs.close(channel_id);
            return Errno::NoMem as isize;
        };
        unsafe { core::ptr::write_unaligned(a0 as *mut u32, cap_b.0) };
    }
    cap_a.0 as isize
}

pub(crate) fn handle_channel_send(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    // a0 = chan_cap, a1 = msg_ptr, a2 = msg_len, a3 = caps_ptr (optional), a4 = caps_count
    if (a2 > 0 && !valid_user_range(a1, a2, CHANNEL_MAX_MSG_BYTES as u64))
        || a2 > CHANNEL_MAX_MSG_BYTES as u64
        || a4 > CHANNEL_MAX_CAPS as u64
        || (a4 > 0 && !valid_user_range(a3, a4 * 4, (CHANNEL_MAX_CAPS * 4) as u64))
    {
        return Errno::Inval as isize;
    }
    let channel_id = {
        let st = SYSCALL_STATE.lock();
        match st.caps.get(CapId(a0 as u32), CapRights::WRITE) {
            Some(e) => match e.object {
                CapObject::Channel { channel_id } => channel_id,
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    };
    let msg = if a2 > 0 {
        unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) }
    } else {
        &[]
    };
    let mut cap_buf = [CapId(0); CHANNEL_MAX_CAPS];
    let cap_count = a4 as usize;
    for (i, slot) in cap_buf.iter_mut().enumerate().take(cap_count) {
        let raw_id = unsafe { core::ptr::read_unaligned((a3 as *const u32).add(i)) };
        *slot = CapId(raw_id);
    }
    match CHANNELS
        .lock()
        .send(channel_id, msg, &cap_buf[..cap_count])
    {
        Ok(()) => {
            let _ = SCHEDULER.lock().wake_ipc_waiters(channel_id, 1);
            msg.len() as isize
        }
        Err(e) => e.to_errno() as isize,
    }
}

pub(crate) fn handle_channel_recv(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    // a0 = chan_cap, a1 = out_msg_ptr, a2 = out_msg_cap, a3 = out_caps_ptr, a4 = out_caps_cap, a5 = out_caps_count_ptr
    if (a2 > 0 && !valid_user_range(a1, a2, CHANNEL_MAX_MSG_BYTES as u64))
        || (a4 > 0 && !valid_user_range(a3, a4 * 4, (CHANNEL_MAX_CAPS * 4) as u64))
        || (a5 != 0 && !valid_user_range(a5, 4, 4))
    {
        return Errno::Inval as isize;
    }
    let channel_id = {
        let st = SYSCALL_STATE.lock();
        match st.caps.get(CapId(a0 as u32), CapRights::READ) {
            Some(e) => match e.object {
                CapObject::Channel { channel_id } => channel_id,
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    };
    let mut msg_buf = [0u8; CHANNEL_MAX_MSG_BYTES];
    let mut cap_buf = [CapId(0); CHANNEL_MAX_CAPS];
    let max_msg = (a2 as usize).min(CHANNEL_MAX_MSG_BYTES);
    let max_caps = (a4 as usize).min(CHANNEL_MAX_CAPS);
    match CHANNELS
        .lock()
        .recv(channel_id, &mut msg_buf[..max_msg], &mut cap_buf[..max_caps])
    {
        Ok((mlen, clen)) => {
            if mlen > 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(msg_buf.as_ptr(), a1 as *mut u8, mlen);
                }
            }
            for (i, cap) in cap_buf.iter().enumerate().take(clen) {
                unsafe {
                    core::ptr::write_unaligned((a3 as *mut u32).add(i), cap.0);
                }
            }
            if a5 != 0 {
                unsafe { core::ptr::write_unaligned(a5 as *mut u32, clen as u32) };
            }
            mlen as isize
        }
        Err(e) => e.to_errno() as isize,
    }
}

pub(crate) fn handle_fence_create(a0: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    match st.caps.insert(
        CapObject::Fence { value: a0 },
        CapRights(CapRights::READ.0 | CapRights::WRITE.0),
    ) {
        Some(cid) => cid.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fence_signal(a0: u64, a1: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    match st.caps.get_mut(CapId(a0 as u32), CapRights::WRITE) {
        Some(e) => match e.object {
            CapObject::Fence { ref mut value } => {
                if a1 > *value {
                    *value = a1;
                }
                0
            }
            _ => Errno::BadCap as isize,
        },
        None => Errno::BadCap as isize,
    }
}

pub(crate) fn handle_fence_wait(a0: u64, a1: u64) -> isize {
    let st = SYSCALL_STATE.lock();
    match st.caps.get(CapId(a0 as u32), CapRights::READ) {
        Some(e) => match e.object {
            CapObject::Fence { value } => {
                if value >= a1 {
                    value as isize
                } else {
                    Errno::Again as isize
                }
            }
            _ => Errno::BadCap as isize,
        },
        None => Errno::BadCap as isize,
    }
}

pub(crate) fn handle_core_lease_acquire(a0: u64) -> isize {
    if !valid_user_range(a0, 16, 16) {
        return Errno::Inval as isize;
    }
    let req = unsafe { *(a0 as *const CoreLeaseRequest) };
    let preferred = if req.core_id == u32::MAX {
        None
    } else {
        Some(req.core_id as usize)
    };
    let mut st = SYSCALL_STATE.lock();
    let lease = match st.topo.as_mut() {
        Some(t) => match t.acquire_exclusive_lease(100, preferred) {
            Ok(l) => l,
            Err(_) => return Errno::Busy as isize,
        },
        None => return Errno::Busy as isize,
    };
    match st.caps.insert(
        CapObject::CoreLease {
            core_id: lease.core_id,
            nohz_full: lease.nohz_full,
        },
        CapRights::PIN_CORE,
    ) {
        Some(cap_id) => cap_id.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_core_lease_release(a0: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let mut st = SYSCALL_STATE.lock();
    let (core_id, nohz_full) = match st.caps.get(cap_id, CapRights::PIN_CORE) {
        Some(e) => match e.object {
            CapObject::CoreLease { core_id, nohz_full } => (core_id, nohz_full),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let _ = st.caps.remove(cap_id);
    if let Some(ref mut topo) = st.topo {
        topo.release_lease(CoreLease {
            core_id,
            task_id: 100,
            nohz_full,
        });
    }
    0
}
