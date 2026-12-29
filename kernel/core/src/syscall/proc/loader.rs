//! Demand-paged ELF64 + `PT_INTERP` streaming loader and SysV initial stack builder.

use super::sandbox_setup::derive_child_sandbox;
use crate::demand_elf::{
    DEFAULT_INTERP_LOAD_BASE, DEMAND_PAGE_SIZE, DemandAddressSpace, DemandVma, PROT_R, PROT_W,
    SysvStackConfig, build_sysv_initial_stack, parse_elf64_to_demand_vmas_into,
};
use crate::elf_audit::{
    EXEC_MONOTONIC_FLOOR_UNIX, StaticAuditReport, StaticSchedProfile, pinned_exec_pki_verifier,
    verify_elf64_signature_streaming,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::SandboxContext;
use crate::state::{ActiveSyscallState, CUSTOM_EXEC_PKI, boot_verify_state, elf_verify_policy, normalize_path};
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN, expected_machine_for_arch_name};
use alloc::vec;
use alloc::vec::Vec;
use kernel_crypto_pki::ValidityClock;
use kernel_hal::{
    Arch, FrameAllocator, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, PlatformDevices,
    VirtAddr,
};
use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::Errno;

pub(super) struct PreparedDemandProcess<PT: PageTable> {
    pub(super) child_pt: PT,
    pub(super) entry_va: u64,
    pub(super) user_stack_top: u64,
    pub(super) user_stack_guard_va: u64,
    pub(super) aspace: DemandAddressSpace,
    pub(super) sandbox: SandboxContext,
    pub(super) app_id: [u8; 24],
    pub(super) app_id_len: usize,
    pub(super) audit: Option<StaticAuditReport>,
    pub(super) sched_profile: Option<StaticSchedProfile>,
    pub(super) has_manifest: bool,
}

fn split_args_for_argv<'a>(raw: &'a str, out: &mut Vec<&'a str>) {
    if raw.contains('\0') {
        for part in raw.split('\0') {
            if !part.is_empty() {
                out.push(part);
            }
        }
    } else {
        for part in raw.split_ascii_whitespace() {
            if !part.is_empty() {
                out.push(part);
            }
        }
    }
}

fn split_env_for_envp<'a>(raw: &'a str, out: &mut Vec<&'a str>) {
    for part in raw.split('\0') {
        if !part.is_empty() {
            out.push(part);
        }
    }
}

/// Streams ELF64 headers (no full-body read!) into a demand-paged [`DemandAddressSpace`],
/// parses `PT_INTERP` if present and loads the dynamic linker at `DEFAULT_INTERP_LOAD_BASE`,
/// allocates the top stack pages with a SysV initial stack + `auxv`, and leaves the remaining
/// stack + segments demand-paged with an unmapped guard page below the stack.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_demand_process<A: Arch, P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    parent_pt: &A::PageTable,
    path_str: &str,
    raw_args: &[u8],
    raw_env: &[u8],
    uid: u64,
    gid: u64,
    boot_cap: u64,
    emit_audit_log: bool,
) -> Result<PreparedDemandProcess<A::PageTable>, Errno> {
    let dev_ptr = st.devices_ptr;
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    if dev_ptr == 0 || alloc_ptr == 0 {
        return Err(Errno::NoEnt);
    }

    let Some((elf_size, _, _)) = crate::syscall::fs::fs_stat_file(path_str) else {
        return Err(Errno::NoEnt);
    };
    if elf_size == 0 {
        return Err(Errno::Inval);
    }

    // Stream only the ELF header + program headers (never eagerly reading 10-200 MiB binaries!).
    let hdr_cap = (elf_size as usize).min(16384);
    let mut hdr_buf = vec![0u8; hdr_cap];
    let hdr_read = crate::syscall::fs::fs_read_file_range::<P>(dev_ptr, path_str, 0, &mut hdr_buf)
        .map_err(|_| Errno::NoEnt)?;
    if hdr_read < 64 {
        return Err(Errno::Inval);
    }

    let mut child_aspace = DemandAddressSpace::new();
    let main_file_id = child_aspace.register_file_path(path_str);
    let main_plan = parse_elf64_to_demand_vmas_into(
        &hdr_buf[..hdr_read],
        main_file_id,
        None,
        child_aspace,
    )
    .map_err(|e| match e {
        x if x == Errno::Perm as i64 => Errno::Perm,
        x if x == Errno::NoMem as i64 => Errno::NoMem,
        _ => Errno::Inval,
    })?;

    let expected_machine = expected_machine_for_arch_name(A::NAME).ok_or(Errno::Inval)?;
    if main_plan.machine != expected_machine {
        return Err(Errno::Inval);
    }

    let bv_state = boot_verify_state();
    let verify_policy = elf_verify_policy();
    let custom_pki = { CUSTOM_EXEC_PKI.lock().clone() };
    let (exec_verifier, verify_clock) = match custom_pki {
        Some((v, c)) => (v, c),
        None => {
            let floor = ValidityClock::MonotonicFloor(EXEC_MONOTONIC_FLOOR_UNIX);
            (
                pinned_exec_pki_verifier(floor).map_err(|_| Errno::Perm)?,
                floor,
            )
        }
    };

    let main_verdict = crate::syscall::fs::with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        match (fs_opt, blk_opt) {
            (Some(fs), Some(blk)) => verify_elf64_signature_streaming(
                &exec_verifier,
                elf_size,
                &hdr_buf[..hdr_read],
                |off, buf| {
                    fs.read_file_range(blk, path_str, off as usize, buf)
                        .map_err(|_| Errno::Fault)
                },
                None,
                verify_clock,
                verify_policy,
            ),
            _ => Err(Errno::NoEnt),
        }
    })?;

    let mut child_aspace = main_plan.address_space;
    let mut exec_entry_va = main_plan.entry_va;
    let mut interp_base = 0u64;
    let has_interp = main_plan.interp.is_some();

    if let Some(interp_span) = main_plan.interp {
        let mut interp_raw = vec![0u8; (interp_span.file_size as usize).min(256)];
        let got = crate::syscall::fs::fs_read_file_range::<P>(
            dev_ptr,
            path_str,
            interp_span.file_offset as usize,
            &mut interp_raw,
        )
        .map_err(|_| Errno::NoEnt)?;
        let nul_pos = interp_raw[..got].iter().position(|&b| b == 0).unwrap_or(got);
        let interp_str = core::str::from_utf8(&interp_raw[..nul_pos]).map_err(|_| Errno::Inval)?;
        let interp_rel = normalize_path(interp_str).ok_or(Errno::Inval)?;

        let Some((interp_size, _, _)) = crate::syscall::fs::fs_stat_file(interp_rel) else {
            return Err(Errno::NoEnt);
        };
        if interp_size == 0 {
            return Err(Errno::Inval);
        }
        let interp_hdr_cap = (interp_size as usize).min(16384);
        let mut interp_hdr_buf = vec![0u8; interp_hdr_cap];
        let interp_hdr_read =
            crate::syscall::fs::fs_read_file_range::<P>(dev_ptr, interp_rel, 0, &mut interp_hdr_buf)
                .map_err(|_| Errno::NoEnt)?;

        let interp_verdict = crate::syscall::fs::with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
            match (fs_opt, blk_opt) {
                (Some(fs), Some(blk)) => verify_elf64_signature_streaming(
                    &exec_verifier,
                    interp_size,
                    &interp_hdr_buf[..interp_hdr_read],
                    |off, buf| {
                        fs.read_file_range(blk, interp_rel, off as usize, buf)
                            .map_err(|_| Errno::Fault)
                    },
                    None,
                    verify_clock,
                    verify_policy,
                ),
                _ => Err(Errno::NoEnt),
            }
        })?;
        // High-privilege Tier 0/1/2 binaries must never load an unsigned PT_INTERP.
        if main_verdict.trust_tier.may_call_os_broker()
            && interp_verdict.trust_tier == TrustTier::UnlockedDevSandbox
        {
            return Err(Errno::Perm);
        }

        let interp_file_id = child_aspace.register_file_path(interp_rel);
        let interp_plan = parse_elf64_to_demand_vmas_into(
            &interp_hdr_buf[..interp_hdr_read],
            interp_file_id,
            Some(DEFAULT_INTERP_LOAD_BASE),
            child_aspace,
        )
        .map_err(|e| match e {
            x if x == Errno::Perm as i64 => Errno::Perm,
            x if x == Errno::NoMem as i64 => Errno::NoMem,
            _ => Errno::Inval,
        })?;
        if interp_plan.machine != expected_machine {
            return Err(Errno::Inval);
        }
        child_aspace = interp_plan.address_space;
        exec_entry_va = interp_plan.entry_va;
        interp_base = DEFAULT_INTERP_LOAD_BASE;
    }

    let sb_plan = derive_child_sandbox::<P>(
        st,
        dev_ptr,
        path_str,
        elf_size,
        &hdr_buf[..hdr_read],
        &main_verdict,
        verify_policy,
        emit_audit_log,
    )?;

    let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
    let mut child_pt = parent_pt
        .clone_kernel_half(alloc)
        .map_err(|_| Errno::NoMem)?;

    // Map top stack pages eagerly for SysV argv/envp/auxv setup, and leave the rest of the
    // 8 MiB (2048 * 4 KiB) stack as a lazy PROT_R|PROT_W DemandVma directly below `USER_VA_MAX`
    // above an unmapped guard page so large compilers/runtimes (Clang, CMake, Firefox) never
    // overflow a 256 KiB stack while costing zero extra physical frames until touched.
    let demand_user_stack_pages = crate::sysconfig_rt::current_user_stack_pages(A::PAGE_SIZE);
    let ps = A::PAGE_SIZE as u64;
    let stack_total_bytes = (demand_user_stack_pages as u64) * ps;
    let stack_top = USER_VA_MAX;
    let stack_base = stack_top - stack_total_bytes;
    let stack_guard_va = stack_base - ps;
    let eager_stack_pages = demand_user_stack_pages.min(4);
    let eager_base = stack_top - (eager_stack_pages as u64) * ps;
    let stack_flags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };

    let mut stack_frames: Vec<(u64, PhysAddr)> = Vec::with_capacity(eager_stack_pages);
    for p in 0..eager_stack_pages {
        let va = eager_base + (p as u64) * ps;
        let Some(pa) = alloc.alloc_frame() else {
            let _ = child_pt.reclaim_lower_half(alloc);
            return Err(Errno::NoMem);
        };
        unsafe {
            core::ptr::write_bytes((hhdm + pa.as_u64()) as *mut u8, 0, A::PAGE_SIZE);
        }
        if child_pt
            .map(VirtAddr::new(va), pa, stack_flags, PageSize::Base, alloc)
            .is_err()
        {
            alloc.dealloc_frame(pa);
            let _ = child_pt.reclaim_lower_half(alloc);
            return Err(Errno::NoMem);
        }
        stack_frames.push((va, pa));
    }

    // Register lower stack region in DemandAddressSpace for lazy growth if stack grows past 4 pages.
    if eager_base > stack_base && stack_base >= USER_VA_MIN {
        let _ = child_aspace.add_vma(DemandVma::new_anon(stack_base, eager_base, PROT_R | PROT_W));
    }

    // Build SysV initial stack (`argc`, `argv`, `envp`, `auxv`).
    let args_str = core::str::from_utf8(raw_args).unwrap_or("");
    let env_str = core::str::from_utf8(raw_env).unwrap_or("");
    let mut argv_vec = Vec::new();
    split_args_for_argv(args_str, &mut argv_vec);
    let mut envp_vec = Vec::new();
    split_env_for_envp(env_str, &mut envp_vec);

    let ticks = A::timer_ticks();
    let mut rand_seed = [0u8; 16];
    rand_seed[..8].copy_from_slice(&ticks.to_le_bytes());
    rand_seed[8..16].copy_from_slice(&(exec_entry_va ^ stack_top).to_le_bytes());

    let stack_cfg = SysvStackConfig {
        stack_top_va: stack_top,
        exec_path: path_str,
        argv: &argv_vec,
        envp: &envp_vec,
        phdr_va: main_plan.phdr_va,
        phent_size: main_plan.phent_size,
        phdr_count: main_plan.phdr_count,
        page_size: DEMAND_PAGE_SIZE,
        interp_base,
        main_entry_va: main_plan.entry_va,
        uid,
        gid,
        boot_cap,
        random_seed: rand_seed,
        entry_sp_offset: if has_interp {
            0
        } else {
            A::USER_STACK_ENTRY_OFFSET
        },
        trust_tier: main_verdict.trust_tier,
        verify_policy,
        boot_status: bv_state.boot_status,
    };

    let user_stack_top = build_sysv_initial_stack(&stack_cfg, |va, bytes| {
        let mut off = 0usize;
        while off < bytes.len() {
            let cur_va = va + off as u64;
            let page_va = cur_va & !(ps - 1);
            let page_off = (cur_va - page_va) as usize;
            let chunk = (bytes.len() - off).min(A::PAGE_SIZE - page_off);
            let Some(&(_, pa)) = stack_frames.iter().find(|&&(v, _)| v == page_va) else {
                return Err(Errno::Inval as i64);
            };
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(off),
                    ((hhdm + pa.as_u64()) as *mut u8).add(page_off),
                    chunk,
                );
            }
            off += chunk;
        }
        Ok(())
    })
    .map_err(|_| {
        let _ = child_pt.reclaim_lower_half(alloc);
        Errno::Inval
    })?;

    Ok(PreparedDemandProcess {
        child_pt,
        entry_va: exec_entry_va,
        user_stack_top,
        user_stack_guard_va: stack_guard_va,
        aspace: child_aspace,
        sandbox: sb_plan.sandbox,
        app_id: sb_plan.app_id,
        app_id_len: sb_plan.app_id_len,
        audit: sb_plan.audit,
        sched_profile: sb_plan.sched_profile,
        has_manifest: sb_plan.has_manifest,
    })
}
