//! Per-process sandbox, manifest, ELF64 static audit, and trust-tier derivation.

use crate::elf_audit::{self, ElfTrustVerdict, StaticAuditReport, StaticSchedProfile};
use crate::sandbox::SandboxContext;
use crate::state::{ActiveSyscallState, resolve_device_by_name};
use crate::syscall::fs::{fs_is_mounted, fs_read_file};
use crate::syscall::sec_perm::apply_persisted_grants_for_app_io;
use alloc::format;
use alloc::vec;
use core::fmt::Write;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::elf_sig::{ElfVerifyPolicy, TrustTier};
use runtime_abi::syscall::Errno;

pub(super) struct ChildSandboxPlan {
    pub(super) sandbox: SandboxContext,
    pub(super) app_id: [u8; 24],
    pub(super) app_id_len: usize,
    pub(super) audit: Option<StaticAuditReport>,
    pub(super) sched_profile: Option<StaticSchedProfile>,
    pub(super) has_manifest: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn derive_child_sandbox<P: PlatformDevices>(
    _st: &ActiveSyscallState,
    dev_ptr: usize,
    path_str: &str,
    elf_size: u64,
    hdr_slice: &[u8],
    main_verdict: &ElfTrustVerdict,
    verify_policy: ElfVerifyPolicy,
    emit_audit_log: bool,
) -> Result<ChildSandboxPlan, Errno> {
    let mut child_app_id = [0u8; 24];
    let mut child_app_id_len = 0usize;
    let mut child_audit: Option<StaticAuditReport> = None;
    let mut child_sched_profile: Option<StaticSchedProfile> = None;
    let mut child_has_manifest = true;

    let analyze_elf = || -> (Option<StaticAuditReport>, Option<StaticSchedProfile>) {
        if elf_size <= 512 * 1024 {
            let mut full = vec![0u8; elf_size as usize];
            if fs_read_file::<P>(dev_ptr, path_str, &mut full).is_ok() {
                return (
                    elf_audit::analyze_elf64(&full),
                    elf_audit::profile_elf64(&full),
                );
            }
        }
        (
            elf_audit::analyze_elf64(hdr_slice),
            elf_audit::profile_elf64(hdr_slice),
        )
    };

    let is_builtin_os_path = path_str.starts_with("bin/")
        || path_str.starts_with("sbin/")
        || path_str.starts_with("libexec/")
        || path_str.starts_with("services/");
    // In Developer Mode (`ElfVerifyPolicy::UnlockedDev`), genuinely unsigned built-in
    // OS rootfs binaries (`/bin/*`, `/sbin/*`, `/libexec/*`, `/services/*`) retain their
    // pre-jv4.4 CLI/service SandboxContext so dev QEMU boots and runs POSIX tools/daemons,
    // while non-OS/user dev paths (`/apps/*`, `/tmp/*`, `/work/*`, `/users/*`, etc.) stay
    // strictly inside `UnlockedDevSandbox` (`PendingConsentQueue`, zero Tier 0/1/2 privileges),
    // and invalid/revoked/Tier-4/tampered signatures STILL hard-fail in all modes.
    let dev_builtin_os_compat = verify_policy == ElfVerifyPolicy::UnlockedDev
        && !main_verdict.signature_present
        && is_builtin_os_path;

    if path_str.starts_with("services/")
        && !main_verdict.trust_tier.may_call_os_broker()
        && !dev_builtin_os_compat
    {
        return Err(Errno::Perm);
    }

    let mut child_sandbox = if main_verdict.trust_tier.may_call_os_broker() || dev_builtin_os_compat
    {
        if let Some(rest) = path_str.strip_prefix("apps/") {
            let app_id = rest.split('/').next().unwrap_or("");
            let nb = app_id.as_bytes();
            let n = nb.len().min(24);
            child_app_id[..n].copy_from_slice(&nb[..n]);
            child_app_id_len = n;

            let (audit_opt, prof_opt) = analyze_elf();
            child_audit = audit_opt;
            child_sched_profile = prof_opt;

            let manifest_path = format!("apps/{}/manifest.toml", app_id);
            let mut mbuf = [0u8; 4096];
            let mlen = fs_read_file::<P>(dev_ptr, &manifest_path, &mut mbuf).ok();
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut ctx = if fs_is_mounted() {
                if let Some(n) = mlen
                    && let Ok(toml) = core::str::from_utf8(&mbuf[..n])
                {
                    child_has_manifest = true;
                    SandboxContext::parse_manifest(toml, 1000, |d| {
                        resolve_device_by_name(devs, d)
                    })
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
            apply_persisted_grants_for_app_io::<P>(dev_ptr, app_id, &mut ctx);
            if emit_audit_log && let Some(rep) = child_audit {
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
            let app_id = "sessiond";
            child_app_id_len = app_id.len();
            child_app_id[..child_app_id_len].copy_from_slice(app_id.as_bytes());
            let (audit_opt, prof_opt) = analyze_elf();
            child_audit = audit_opt;
            child_sched_profile = prof_opt;
            child_has_manifest = false;
            let mut s = SandboxContext::for_service(2, "data/services/sessiond/", 0, false);
            s.add_path_prefix("config/");
            s.add_path_prefix("apps/");
            s.add_path_prefix("machine.id");
            s.add_path_prefix("run/");
            s.consent_policy = crate::sandbox::ConsentPolicy::InteractivePromptRequired;
            apply_persisted_grants_for_app_io::<P>(dev_ptr, app_id, &mut s);
            s
        } else {
            SandboxContext::unrestricted_root()
        }
    } else if main_verdict.trust_tier == TrustTier::Tier3VerifiedApp {
        if let Some(rest) = path_str.strip_prefix("apps/") {
            let app_id = rest.split('/').next().unwrap_or("");
            let nb = app_id.as_bytes();
            let n = nb.len().min(24);
            child_app_id[..n].copy_from_slice(&nb[..n]);
            child_app_id_len = n;

            let (audit_opt, prof_opt) = analyze_elf();
            child_audit = audit_opt;
            child_sched_profile = prof_opt;

            let manifest_path = format!("apps/{}/manifest.toml", app_id);
            let mut mbuf = [0u8; 4096];
            let mlen = fs_read_file::<P>(dev_ptr, &manifest_path, &mut mbuf).ok();
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut ctx = if fs_is_mounted() {
                if let Some(n) = mlen
                    && let Ok(toml) = core::str::from_utf8(&mbuf[..n])
                {
                    child_has_manifest = true;
                    SandboxContext::parse_manifest(toml, 1000, |d| {
                        resolve_device_by_name(devs, d)
                    })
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
            ctx.add_path_prefix("lib/");
            apply_persisted_grants_for_app_io::<P>(dev_ptr, app_id, &mut ctx);
            ctx
        } else {
            let mut ctx = SandboxContext::parse_manifest("", 1000, |_| None);
            ctx.add_path_prefix("lib/");
            ctx
        }
    } else if let Some(rest) = path_str.strip_prefix("apps/") {
        let app_id = rest.split('/').next().unwrap_or("");
        let nb = app_id.as_bytes();
        let n = nb.len().min(24);
        child_app_id[..n].copy_from_slice(&nb[..n]);
        child_app_id_len = n;
        let (audit_opt, prof_opt) = analyze_elf();
        child_audit = audit_opt;
        child_sched_profile = prof_opt;
        let mut ctx = SandboxContext::unlocked_dev_sandbox(1000);
        if fs_is_mounted() {
            let manifest_path = format!("apps/{}/manifest.toml", app_id);
            let mut mbuf = [0u8; 4096];
            if let Ok(mlen) = fs_read_file::<P>(dev_ptr, &manifest_path, &mut mbuf)
                && let Ok(toml) = core::str::from_utf8(&mbuf[..mlen])
            {
                let parsed = SandboxContext::parse_manifest(toml, 1000, |_| None);
                ctx.max_vmo_bytes = parsed.max_vmo_bytes;
                for i in 0..parsed.path_prefix_count {
                    let len = parsed.path_prefix_lens[i] as usize;
                    if let Ok(pfx_entry) = core::str::from_utf8(&parsed.path_prefixes[i][..len]) {
                        ctx.add_path_prefix(pfx_entry);
                    }
                }
            }
        }
        let has_prefix = |c: &SandboxContext, target: &str| -> bool {
            let tb = target.as_bytes();
            (0..c.path_prefix_count).any(|i| {
                let len = c.path_prefix_lens[i] as usize;
                &c.path_prefixes[i][..len] == tb
            })
        };
        let pfx = format!("apps/{}/", app_id);
        if !has_prefix(&ctx, &pfx) {
            ctx.add_path_prefix(&pfx);
        }
        if !has_prefix(&ctx, "lib/") {
            ctx.add_path_prefix("lib/");
        }
        apply_persisted_grants_for_app_io::<P>(dev_ptr, app_id, &mut ctx);
        ctx
    } else {
        let mut ctx = SandboxContext::unlocked_dev_sandbox(1000);
        ctx.add_path_prefix("lib/");
        ctx
    };

    if !dev_builtin_os_compat {
        child_sandbox.bind_verified_identity(
            main_verdict.trust_tier,
            main_verdict.publisher_spki_sha256,
            main_verdict.publisher_cn.as_deref(),
        );
    }

    Ok(ChildSandboxPlan {
        sandbox: child_sandbox,
        app_id: child_app_id,
        app_id_len: child_app_id_len,
        audit: child_audit,
        sched_profile: child_sched_profile,
        has_manifest: child_has_manifest,
    })
}
