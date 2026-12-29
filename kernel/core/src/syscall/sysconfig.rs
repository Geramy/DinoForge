//! `SyscallNr::SysConfigApply` (`130`) and `SyscallNr::SysConfigQuery` (`131`) handlers
//! with `PendingConsentQueue` authorization gating and shared `R--` VMO + user VA mapping.

use crate::cap::CapObject;
use crate::demand_elf::DemandVma;
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::{ConsentDecision, PendingConsentRequest};
use crate::sched::MAX_CORES;
use crate::state::{SCHEDULER, SYSCALL_STATE, VmoBacking, current_caller_pid, valid_user_range};
use crate::sync::SpinLock;
use crate::syscall::sec_perm::approve_consent_request;
use crate::sysconfig_rt::{
    self, SysConfigVerifyError, active_generation, active_kernel_ro_va, active_phys_pa,
    active_status_flags, apply_verified_blob, pending_generation, read_active_blob,
    record_approved_sysconfig_generation, root_verifying_key, set_pending_generation,
    system_ram_bytes, take_approved_sysconfig_generation, verify_candidate_blob,
};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use kernel_hal::{
    Arch, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, PlatformDevices, VirtAddr,
};
use runtime_abi::sysconfig::{SYSCONFIG_ABI_VERSION, SYSCONFIG_FLAG_RELEASE, SysConfigBlob};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, PERM_KIND_SYSCONFIG, PROT_R, SYSCONFIG_APPLY_REBOOT_REQUIRED,
    SysConfigQueryInfo,
};

/// Inspects capability rights on a `SysConfigQuery`-minted VMO handle (for kernel/integration verification).
pub fn query_vmo_cap_rights(cap_id: u32) -> Option<CapRights> {
    let st = SYSCALL_STATE.lock();
    st.caps
        .get(CapId(cap_id), CapRights::READ)
        .map(|entry| entry.rights)
}

/// Explicitly approves a queued `PERM_KIND_SYSCONFIG` consent request and records the
/// one-shot `(app_id, generation)` authorization so the caller's retry succeeds.
pub fn approve_sysconfig_consent<P: PlatformDevices>(req_id: u32) -> Option<PendingConsentRequest> {
    let approved = approve_consent_request::<P>(req_id)?;
    if approved.perm_kind == PERM_KIND_SYSCONFIG {
        record_approved_sysconfig_generation(approved.app_id_str(), approved.arg0);
    }
    Some(approved)
}

fn current_task_mm<A: Arch>() -> Option<Arc<SpinLock<crate::state::ProcessMm>>> {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let sched = SCHEDULER.lock();
    sched
        .current_task(cpu_id)
        .and_then(|idx| sched.task(idx))
        .and_then(|tcb| tcb.mm.as_ref().map(Arc::clone))
}

/// Mints a strictly read-only (`R--`) shared VMO capability and maps the active
/// `SysConfigBlob` frame as `USER_RO` (`readable=true, writable=false, executable=false, user=true`).
fn mint_and_map_ro_sysconfig_vmo<A: Arch>(active_pa: u64) -> (u32, u64) {
    if active_pa == 0 {
        return (0, 0);
    }
    let proc_mm = current_task_mm::<A>();
    let mut st = SYSCALL_STATE.lock();
    let ps = A::PAGE_SIZE as u64;
    let alloc_ptr = st.alloc_ptr;

    if !st.vmo_store.contains_key(&active_pa) {
        let mut backing = VmoBacking::new_scatter_gather(
            active_pa,
            ps,
            A::PAGE_SIZE,
            vec![Some(PhysAddr::new(active_pa))],
        );
        backing.prot = PROT_R;
        st.vmo_store.insert(active_pa, backing);
    }

    let Some(cap_id) = st.caps.insert(
        CapObject::Vmo {
            phys_base: active_pa,
            size_bytes: ps,
        },
        // Strictly R--: READ | MAP only (no WRITE, no DMA).
        CapRights(CapRights::READ.0 | CapRights::MAP.0),
    ) else {
        return (0, 0);
    };

    let mut user_ro_va = st
        .vmo_store
        .get(&active_pa)
        .and_then(|b| b.mapped_va)
        .unwrap_or(0);

    if user_ro_va == 0 && alloc_ptr != 0 {
        let proc_mm_eff = proc_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
        let candidate_va = if let Some(ref mm) = proc_mm_eff {
            let mm_g = mm.lock();
            let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
            mm_g.demand_aspace.find_free_region(min_va, ps, 0, ps)
        } else {
            let min_va = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
            st.demand_aspace.find_free_region(min_va, ps, 0, ps)
        };

        if let Some(va) = candidate_va {
            let user_ro_flags = PageFlags {
                readable: true,
                writable: false,
                executable: false,
                user: true,
                global: false,
                mem_type: MemoryType::NormalWriteBack,
            };
            let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
            let mut pt = A::active_page_table();
            if pt
                .map(
                    VirtAddr::new(va),
                    PhysAddr::new(active_pa),
                    user_ro_flags,
                    PageSize::Base,
                    alloc,
                )
                .is_ok()
            {
                <A::PageTable as PageTable>::flush_page_local(VirtAddr::new(va));
                let vma = DemandVma {
                    start_va: va,
                    end_va: va + ps,
                    seg_va_base: va,
                    file_offset: 0,
                    file_size: core::mem::size_of::<SysConfigBlob>() as u64,
                    mem_size: ps,
                    flags: PROT_R,
                    file_id: 0,
                    is_shared_ro: true,
                    was_writable: false,
                };
                if let Some(ref mm) = proc_mm_eff {
                    let mut mm_g = mm.lock();
                    let _ = mm_g.demand_aspace.add_vma(vma);
                    if va + ps > mm_g.next_user_mmap_va {
                        mm_g.next_user_mmap_va = va + ps;
                    }
                } else {
                    let _ = st.demand_aspace.add_vma(vma);
                    if va + ps > st.next_user_mmap_va {
                        st.next_user_mmap_va = va + ps;
                    }
                }
                if let Some(b) = st.vmo_store.get_mut(&active_pa) {
                    b.mapped_va = Some(va);
                    b.map_refcount = b.map_refcount.saturating_add(1);
                }
                user_ro_va = va;
            }
        }
    }

    (cap_id.0, user_ro_va)
}

fn build_query_info<A: Arch>(vmo_cap_id: u32, user_ro_va: u64) -> SysConfigQueryInfo {
    SysConfigQueryInfo {
        abi_version: SYSCONFIG_ABI_VERSION,
        vmo_cap_id,
        generation: active_generation(),
        rcu_epoch: sysconfig_rt::active_epoch(),
        kernel_ro_va: active_kernel_ro_va(),
        user_ro_va,
        blob_bytes: core::mem::size_of::<SysConfigBlob>() as u32,
        flags: active_status_flags(),
        pending_generation: pending_generation(),
    }
}

/// `SyscallNr::SysConfigApply` (`130`):
/// `(blob_ptr, blob_len, out_info_ptr, approval_token, 0, 0) -> 0 | SYSCONFIG_APPLY_REBOOT_REQUIRED | -errno`
pub(crate) fn handle_sysconfig_apply<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    let expected_len = core::mem::size_of::<SysConfigBlob>();
    if a0 == 0 || a1 as usize != expected_len {
        return Errno::Inval as isize;
    }
    if !valid_user_range(a0, a1, expected_len as u64) {
        return Errno::Fault as isize;
    }
    let info_len = core::mem::size_of::<SysConfigQueryInfo>() as u64;
    if a2 != 0 && !valid_user_range(a2, info_len, info_len) {
        return Errno::Fault as isize;
    }

    // TrustTier / OS broker gate FIRST so unprivileged Tier-3 / UnlockedDevSandbox
    // callers are rejected immediately with `Errno::Perm` before parsing or verifying blobs.
    let sched_pid = current_caller_pid::<A>();
    {
        let st = SYSCALL_STATE.lock();
        let caller_pid = if sched_pid != 0 { sched_pid } else { st.active_pid };
        if st.is_revoked_for(caller_pid) || !st.sandbox_for(caller_pid).check_sysconfig_apply_allowed() {
            return Errno::Perm as isize;
        }
    }

    let candidate: SysConfigBlob = unsafe { core::ptr::read_unaligned(a0 as *const SysConfigBlob) };
    let current = read_active_blob();
    let ram_bytes = system_ram_bytes();
    let vk = root_verifying_key();
    let release_mode =
        !cfg!(debug_assertions) || (candidate.header.flags & SYSCONFIG_FLAG_RELEASE) != 0;

    let signed_verified = match verify_candidate_blob(
        &candidate,
        Some(&current),
        ram_bytes,
        release_mode,
        vk.as_ref(),
    ) {
        Ok(sv) => sv,
        Err(SysConfigVerifyError::PayloadShaMismatch)
        | Err(SysConfigVerifyError::SignatureMissing)
        | Err(SysConfigVerifyError::SignatureInvalid)
        | Err(SysConfigVerifyError::GenerationRollback) => return Errno::Perm as isize,
        Err(SysConfigVerifyError::SchemaOrBounds(e)) => {
            use runtime_abi::sysconfig::SysConfigError;
            return match e {
                SysConfigError::SecurityDowngrade(_) | SysConfigError::GenerationRollback => {
                    Errno::Perm as isize
                }
                SysConfigError::RamOversubscription | SysConfigError::InsufficientSystemRam => {
                    Errno::NoMem as isize
                }
                _ => Errno::Inval as isize,
            };
        }
        Err(_) => return Errno::Inval as isize,
    };

    // Explicit PendingConsentQueue / Tier-2+ Admin authorization gate (NEVER silently auto-approves!).
    let (alloc_ptr, hhdm_offset) = {
        let mut st = SYSCALL_STATE.lock();
        let caller_pid = if sched_pid != 0 { sched_pid } else { st.active_pid };
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
        let (consent_policy, sb_uid, broker_ok) = {
            let sb = st.sandbox_for(caller_pid);
            (
                sb.consent_policy,
                sb.uid,
                sb.check_sysconfig_apply_allowed(),
            )
        };
        if !broker_ok {
            return Errno::Perm as isize;
        }

        let app_id = String::from(st.app_id_for(caller_pid));
        let grant_line = format!("{}:sysconfig", app_id);
        let deny_line = format!("!deny:{}", grant_line);
        let db = crate::syscall::sec_perm::read_grants_db_io::<P>(st.devices_ptr);
        if db.lines().any(|l| l == deny_line) {
            return Errno::Perm as isize;
        }
        let already_granted = db.lines().any(|l| l == grant_line)
            || take_approved_sysconfig_generation(&app_id, candidate.header.generation);
        let approval_token = if a3 != 0 { Some(a3) } else { None };

        match st.consent_queue.evaluate_request(
            consent_policy,
            already_granted,
            approval_token,
            sb_uid,
            &app_id,
            PERM_KIND_SYSCONFIG,
            candidate.header.generation,
            "sysconfig",
        ) {
            ConsentDecision::Approved => (st.alloc_ptr, st.hhdm_offset),
            ConsentDecision::Pending(_req_id) => {
                set_pending_generation(candidate.header.generation);
                return Errno::Again as isize;
            }
            ConsentDecision::Denied => return Errno::Perm as isize,
        }
    };

    let Ok(report) = apply_verified_blob::<A>(
        candidate,
        alloc_ptr,
        hhdm_offset,
        signed_verified,
        false,
    ) else {
        return Errno::NoMem as isize;
    };

    if a2 != 0 {
        let (vmo_cap_id, user_ro_va) = mint_and_map_ro_sysconfig_vmo::<A>(report.phys_pa);
        let info = build_query_info::<A>(vmo_cap_id, user_ro_va);
        unsafe {
            core::ptr::write_unaligned(a2 as *mut SysConfigQueryInfo, info);
        }
    }

    if report.reboot_required {
        SYSCONFIG_APPLY_REBOOT_REQUIRED as isize
    } else {
        0
    }
}

/// `SyscallNr::SysConfigQuery` (`131`):
/// `(out_info_ptr, flags, 0, 0, 0, 0) -> 0 | -errno`
pub(crate) fn handle_sysconfig_query<A: Arch>(a0: u64, _a1: u64) -> isize {
    let info_len = core::mem::size_of::<SysConfigQueryInfo>() as u64;
    if a0 == 0 || !valid_user_range(a0, info_len, info_len) {
        return Errno::Fault as isize;
    }

    let sched_pid = current_caller_pid::<A>();
    {
        let st = SYSCALL_STATE.lock();
        let caller_pid = if sched_pid != 0 { sched_pid } else { st.active_pid };
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
    }

    let (vmo_cap_id, user_ro_va) = mint_and_map_ro_sysconfig_vmo::<A>(active_phys_pa());
    let info = build_query_info::<A>(vmo_cap_id, user_ro_va);
    unsafe {
        core::ptr::write_unaligned(a0 as *mut SysConfigQueryInfo, info);
    }
    0
}
