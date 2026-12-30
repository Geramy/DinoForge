//! CSPRNG (`getrandom`), VirtIO/Touch input polling, and TPM2/SEP/vault security syscalls.

use crate::state::{
    SECURITY_ENGINE, SYSCALL_STATE, current_caller_pid_registered, valid_user_range,
};
use core::sync::atomic::{AtomicU64, Ordering};
use drv_sec_tpm2::ChaChaShaCsprng;
use drv_virtio_input::DecodedInputEvent;
use kernel_driver_kit::sec_crtp::SecurityHw;
use kernel_hal::{Arch, PlatformDevices};
use runtime_abi::elf_sig::ElfVerifyPolicy;
use runtime_abi::syscall::{
    Errno, InputEventAbi, SEC_ATTEST_FLAG_BOOT_ENFORCING, SEC_ATTEST_FLAG_BOOT_SIG_PRESENT,
    SEC_ATTEST_FLAG_DEV_MODE_ACTIVE, SEC_ATTEST_FLAG_MEASURED_BOOT, SEC_ATTEST_FLAG_SEV_SNP,
    SEC_ATTEST_FLAG_VERIFIED_BOOT, SEC_STATUS_FLAG_APPLE_SEP_PAC, SEC_STATUS_FLAG_BOOT_ENFORCING,
    SEC_STATUS_FLAG_DEV_MODE_ACTIVE, SEC_STATUS_FLAG_MEASURED_BOOT, SEC_STATUS_FLAG_SEV_SNP,
    SEC_STATUS_FLAG_TPM2, SEC_STATUS_FLAG_VERIFIED_BOOT, SecAttestReport, SecStatusInfo,
};

static GETRANDOM_SEQ: AtomicU64 = AtomicU64::new(1);

/// Cryptographically strong CSPRNG syscall (`SyscallNr::GetRandom = 121`).
/// Uses hardware entropy from `SECURITY_ENGINE` when present, mixed with monotonic ticks,
/// CPU ID, and an atomic call counter via ChaCha20/SHA-256 DRBG.
pub(crate) fn handle_get_random<A: Arch>(a0: u64, a1: u64, _a2: u64) -> isize {
    let len = a1 as usize;
    if len == 0 {
        return 0;
    }
    if len > 65_536 || !valid_user_range(a0, a1, 65_536) {
        return Errno::Inval as isize;
    }
    let mut prng = ChaChaShaCsprng::new(b"dinoforge.sys.getrandom.v1");
    let seq = GETRANDOM_SEQ.fetch_add(1, Ordering::Relaxed);
    let ticks = A::timer_ticks();
    let cpu = A::cpu_id();
    let mut seed = [0u8; 24];
    seed[0..8].copy_from_slice(&ticks.to_le_bytes());
    seed[8..16].copy_from_slice(&seq.to_le_bytes());
    seed[16..24].copy_from_slice(&(cpu.0 as u64).to_le_bytes());
    prng.seed_entropy(&seed);
    if let Some(ref mut sec) = *SECURITY_ENGINE.lock() {
        let hw_ent = sec.hw.hw_random_32();
        prng.seed_entropy(&hw_ent);
    }
    let dst = unsafe { core::slice::from_raw_parts_mut(a0 as *mut u8, len) };
    let mut off = 0usize;
    while off < len {
        let blk = prng.next_32();
        let take = (len - off).min(32);
        dst[off..off + take].copy_from_slice(&blk[..take]);
        off += take;
    }
    len as isize
}

pub(crate) fn handle_input_poll<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<InputEventAbi>() as u64, 32) {
        return Errno::Inval as isize;
    }
    let now_ns = A::now_ns();
    let dev_ptr = {
        let mut st = SYSCALL_STATE.lock();
        let w = st.gfx_info.width.max(320);
        let h = st.gfx_info.height.max(200);
        for slot in &mut st.virtio_inputs {
            if let Some(inp) = slot.as_mut()
                && let Some(decoded) = inp.poll_decoded(w, h)
            {
                let abi = match decoded {
                    DecodedInputEvent::KeyChar(c) => InputEventAbi {
                        kind: 1,
                        a: c as u32,
                        b: 0,
                        _pad: 0,
                    },
                    DecodedInputEvent::KeyEnter => InputEventAbi {
                        kind: 2,
                        a: 0,
                        b: 0,
                        _pad: 0,
                    },
                    DecodedInputEvent::KeyBackspace => InputEventAbi {
                        kind: 3,
                        a: 0,
                        b: 0,
                        _pad: 0,
                    },
                    DecodedInputEvent::MouseMoveAbs { x, y } => InputEventAbi {
                        kind: 4,
                        a: x,
                        b: y,
                        _pad: 0,
                    },
                    DecodedInputEvent::MouseButton { left, pressed } => InputEventAbi {
                        kind: 5,
                        a: left as u32,
                        b: pressed as u32,
                        _pad: 0,
                    },
                };
                unsafe { core::ptr::write_unaligned(a0 as *mut InputEventAbi, abi) };
                return 1;
            }
        }
        if let Ok((Some(touch_ev), _)) = st.touch_engine.poll_at(now_ns) {
            unsafe { core::ptr::write_unaligned(a0 as *mut InputEventAbi, touch_ev) };
            return 1;
        }
        st.devices_ptr
    };
    // `SYSCALL_STATE` is released before polling platform input hardware so syscalls on
    // other cores never stall during I2C/UART transactions; `try_lock_fs_io()` ensures
    // non-blocking `&mut P` exclusivity against `boot_block_mut` and power/DVFS.
    if dev_ptr != 0
        && let Some(_fs_guard) = crate::syscall::fs::try_lock_fs_io()
    {
        let devices = unsafe { &mut *(dev_ptr as *mut P) };
        if let Some(plat_ev) = devices.poll_input_event(now_ns) {
            unsafe { core::ptr::write_unaligned(a0 as *mut InputEventAbi, plat_ev) };
            return 1;
        }
    }
    0
}

pub(crate) fn handle_sec_status(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<SecStatusInfo>() as u64, 128) {
        return Errno::Inval as isize;
    }
    let guard = SECURITY_ENGINE.lock();
    let Some(ref sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    let caps = sec.capabilities();
    let mut cname = [0u8; 24];
    let nb = caps.chip_name.as_bytes();
    let n = nb.len().min(24);
    cname[..n].copy_from_slice(&nb[..n]);
    let bv = crate::state::boot_verify_state();
    let mut flags = 0u32;
    if caps.measured_boot {
        flags |= SEC_STATUS_FLAG_MEASURED_BOOT;
    }
    if caps.hw_tpm2 {
        flags |= SEC_STATUS_FLAG_TPM2;
    }
    if caps.amd_sev_snp {
        flags |= SEC_STATUS_FLAG_SEV_SNP;
    }
    if caps.apple_sep_pac {
        flags |= SEC_STATUS_FLAG_APPLE_SEP_PAC;
    }
    if bv.boot_verified {
        flags |= SEC_STATUS_FLAG_VERIFIED_BOOT;
    }
    if crate::state::is_developer_mode_enabled() {
        flags |= SEC_STATUS_FLAG_DEV_MODE_ACTIVE;
    }
    if bv.elf_verify_policy == ElfVerifyPolicy::Enforcing {
        flags |= SEC_STATUS_FLAG_BOOT_ENFORCING;
    }
    let out = SecStatusInfo {
        chip_name: cname,
        unlocked_mask: sec.unlocked_mask(),
        flags,
        pcr_root: sec.pcr_root(),
    };
    unsafe { core::ptr::write_unaligned(a0 as *mut SecStatusInfo, out) };
    0
}

pub(crate) fn handle_sec_unlock_user(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a1, a2, 128) {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    if !SYSCALL_STATE
        .lock()
        .sandbox_for(caller_pid)
        .check_vault_op_allowed()
    {
        return Errno::Perm as isize;
    }
    let uid = a0 as u16;
    let pass = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let mut guard = SECURITY_ENGINE.lock();
    let Some(ref mut sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    match sec.unlock_user(uid, pass) {
        Ok(()) => 0,
        Err(_) => Errno::Perm as isize,
    }
}

pub(crate) fn handle_sec_lock_vault(a0: u64) -> isize {
    let caller_pid = current_caller_pid_registered();
    if !SYSCALL_STATE
        .lock()
        .sandbox_for(caller_pid)
        .check_vault_op_allowed()
    {
        return Errno::Perm as isize;
    }
    let uid = a0 as u16;
    let mut guard = SECURITY_ENGINE.lock();
    let Some(ref mut sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    if sec.lock_user_vault(uid) {
        0
    } else {
        Errno::NoEnt as isize
    }
}

pub(crate) fn handle_sec_attest(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, 16, 16)
        || !valid_user_range(a1, core::mem::size_of::<SecAttestReport>() as u64, 128)
    {
        return Errno::Inval as isize;
    }
    let mut nonce = [0u8; 16];
    unsafe {
        core::ptr::copy_nonoverlapping(a0 as *const u8, nonce.as_mut_ptr(), 16);
    }
    let mut guard = SECURITY_ENGINE.lock();
    let Some(ref mut sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    let q = sec.attest(&nonce);
    let bv = crate::state::boot_verify_state();
    let mut flags = 0u32;
    if q.measured_boot {
        flags |= SEC_ATTEST_FLAG_MEASURED_BOOT;
    }
    if q.sev_snp_active {
        flags |= SEC_ATTEST_FLAG_SEV_SNP;
    }
    if bv.boot_verified {
        flags |= SEC_ATTEST_FLAG_VERIFIED_BOOT;
    }
    if bv.signature_present {
        flags |= SEC_ATTEST_FLAG_BOOT_SIG_PRESENT;
    }
    if bv.boot_policy == ElfVerifyPolicy::Enforcing {
        flags |= SEC_ATTEST_FLAG_BOOT_ENFORCING;
    }
    if crate::state::is_developer_mode_enabled() {
        flags |= SEC_ATTEST_FLAG_DEV_MODE_ACTIVE;
    }
    let rep = SecAttestReport {
        pcr_root: q.pcr_root,
        signature: q.signature,
        flags,
        _pad: 0,
    };
    unsafe { core::ptr::write_unaligned(a1 as *mut SecAttestReport, rep) };
    0
}
