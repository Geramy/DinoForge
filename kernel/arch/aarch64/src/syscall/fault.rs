//! AArch64 EL0/EL1 synchronous fault diagnostics, demand-paging hook, and `FaultHandlerRegister` trampoline.

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

/// AArch64 `ESR_EL1.EC` (bits 31:26) exception class constants.
pub const EC_FP_ASIMD_TRAP: u32 = 0x07;
pub const EC_ILLEGAL_EXECUTION: u32 = 0x0E;
pub const EC_SVC64: u32 = 0x15;
pub const EC_INST_ABORT_LOWER_EL: u32 = 0x20;
pub const EC_PC_ALIGNMENT: u32 = 0x22;
pub const EC_DATA_ABORT_LOWER_EL: u32 = 0x24;
pub const EC_SP_ALIGNMENT: u32 = 0x26;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserFaultTrampolineOut {
    pub handler_va: u64,
    pub alt_stack_top: u64,
}

pub type UserPageFaultHook = fn(u64, u64, u64, &mut UserFaultTrampolineOut) -> isize;
static USER_PAGE_FAULT_HOOK: AtomicU64 = AtomicU64::new(0);
static LAZY_SIMD_TRAP_COUNT: AtomicU64 = AtomicU64::new(0);
static LAZY_SIMD_HOOK: AtomicU64 = AtomicU64::new(0);

/// Registers an optional callback invoked when `EC=0x07` lazily wakes EL0 FP/NEON state.
pub fn register_lazy_simd_hook(hook: Option<fn()>) {
    let addr = hook.map(|f| f as usize as u64).unwrap_or(0);
    LAZY_SIMD_HOOK.store(addr, Ordering::Release);
}

pub fn lazy_simd_trap_count() -> u64 {
    LAZY_SIMD_TRAP_COUNT.load(Ordering::Relaxed)
}

pub fn register_user_page_fault_hook(hook: Option<UserPageFaultHook>) {
    let addr = hook.map(|f| f as usize as u64).unwrap_or(0);
    USER_PAGE_FAULT_HOOK.store(addr, Ordering::Release);
}

static LAST_USER_ESR: AtomicU64 = AtomicU64::new(0);
static LAST_USER_FAR: AtomicU64 = AtomicU64::new(0);
static LAST_USER_ELR: AtomicU64 = AtomicU64::new(0);
static USER_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);

static LAST_EL1_ESR: AtomicU64 = AtomicU64::new(0);
static LAST_EL1_FAR: AtomicU64 = AtomicU64::new(0);
static LAST_EL1_ELR: AtomicU64 = AtomicU64::new(0);
static EL1_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);

/// Diagnostic record captured on EL0 or EL1 synchronous exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64FaultRecord {
    pub esr: u64,
    pub far: u64,
    pub elr: u64,
    pub ec: u32,
}

/// Returns diagnostics for the most recent recovered EL0 fault (`Data Abort`, `Inst Abort`, etc.).
pub fn last_user_fault() -> Aarch64FaultRecord {
    let esr = LAST_USER_ESR.load(Ordering::Acquire);
    Aarch64FaultRecord {
        esr,
        far: LAST_USER_FAR.load(Ordering::Acquire),
        elr: LAST_USER_ELR.load(Ordering::Acquire),
        ec: ((esr >> 26) & 0x3F) as u32,
    }
}

pub fn user_fault_count() -> u64 {
    USER_FAULT_COUNT.load(Ordering::Relaxed)
}

/// Returns diagnostics for the most recent EL1 kernel fault.
pub fn last_el1_fault() -> Aarch64FaultRecord {
    let esr = LAST_EL1_ESR.load(Ordering::Acquire);
    Aarch64FaultRecord {
        esr,
        far: LAST_EL1_FAR.load(Ordering::Acquire),
        elr: LAST_EL1_ELR.load(Ordering::Acquire),
        ec: ((esr >> 26) & 0x3F) as u32,
    }
}

pub fn el1_fault_count() -> u64 {
    EL1_FAULT_COUNT.load(Ordering::Relaxed)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserFaultContext {
    fault_va: u64,
    fault_code: u64,
    pc: u64,
    sp: u64,
    lr: u64,
    _pad: u64,
}

#[cfg(target_os = "none")]
#[inline]
fn is_el0_page_writable(va: u64) -> bool {
    let par: u64;
    unsafe {
        asm!(
            "at s1e0w, {va}",
            "isb",
            "mrs {par}, par_el1",
            va = in(reg) va,
            par = out(reg) par,
            options(nomem, nostack)
        );
    }
    (par & 1) == 0
}

#[inline]
fn is_el0_range_writable(start: u64, len: u64) -> bool {
    if start < 4096 || len == 0 { return false; }
    let Some(end) = start.checked_add(len - 1) else { return false; };
    if end >= 0x0000_8000_0000_0000 { return false; }
    #[cfg(target_os = "none")]
    {
        let mut page = start & !0xFFF;
        let last_page = end & !0xFFF;
        loop {
            if !is_el0_page_writable(page) { return false; }
            if page == last_page { break; }
            page += 4096;
        }
        true
    }
    #[cfg(not(target_os = "none"))]
    { let _ = end; true }
}

#[cfg(target_os = "none")]
static PL011_DIAG_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(target_os = "none")]
struct DiagLockGuard;
#[cfg(target_os = "none")]
impl Drop for DiagLockGuard {
    fn drop(&mut self) { PL011_DIAG_LOCK.store(false, Ordering::Release); }
}
#[cfg(target_os = "none")]
fn lock_diag() -> DiagLockGuard {
    while PL011_DIAG_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    DiagLockGuard
}
#[cfg(target_os = "none")]
pub(super) fn log_arch_err(msg: &str, pid: u32, tid: u32, a: u64, b: u64) {
    use core::fmt::Write;
    let _g = lock_diag();
    let _ = writeln!(Pl011DiagWriter, "{} pid={} tid={} a={:#x} b={:#x}", msg, pid, tid, a, b);
}
#[cfg(target_os = "none")]
struct Pl011DiagWriter;

#[cfg(target_os = "none")]
impl core::fmt::Write for Pl011DiagWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if crate::apple::is_aic_active() { return Ok(()); }
        let is_tegra_uarta = crate::gic::is_gicv2();
        let base: u64 = if is_tegra_uarta { 0xffff_8000_7000_6000 } else { 0xffff_8000_0900_0000 };
        for b in s.bytes() {
            if b == b'\n' { Self::tx(base, is_tegra_uarta, b'\r'); }
            Self::tx(base, is_tegra_uarta, b);
        }
        Ok(())
    }
}

#[cfg(target_os = "none")]
impl Pl011DiagWriter {
    #[inline]
    fn tx(base: u64, is_ns16550_32: bool, b: u8) {
        unsafe {
            for _ in 0..100_000u32 {
                let ready = if is_ns16550_32 { (crate::mmio::mmio_read32(base + 0x14) & 0x20) != 0 } else { (crate::mmio::mmio_read32(base + 0x18) & (1 << 5)) == 0 };
                if ready { break; }
            }
            crate::mmio::mmio_write32(base, b as u32);
        }
    }
}

#[cfg(target_os = "none")]
#[inline]
fn read_user_u64(pt: &crate::paging::Aarch64PageTable<4096>, va: u64) -> Option<u64> {
    use kernel_hal::{PageTable as _, VirtAddr};
    if va < 4096 || (va & 7) != 0 || va.checked_add(8).is_none_or(|e| e > 0x0000_8000_0000_0000) {
        return None;
    }
    let pa = pt.translate(VirtAddr::new(va & !0xFFF))?;
    let ptr = (0xffff_8000_0000_0000u64.wrapping_add(pa.as_u64() & !0xFFF) + (va & 0xFFF)) as *const u64;
    Some(unsafe { core::ptr::read_unaligned(ptr) })
}

fn dump_user_fault_diag(elr: u64, frame_ptr: *mut u64) {
    if frame_ptr.is_null() { return; }
    #[cfg(target_os = "none")]
    {
        use core::fmt::Write;
        let (x0, x1, x2, x3, x8, x9, x11, x19, x20, x21, x22, fp, lr, sp) = unsafe {
            (*frame_ptr.add(0), *frame_ptr.add(1), *frame_ptr.add(2), *frame_ptr.add(3),
             *frame_ptr.add(8), *frame_ptr.add(9), *frame_ptr.add(11),
             *frame_ptr.add(19), *frame_ptr.add(20), *frame_ptr.add(21), *frame_ptr.add(22),
             *frame_ptr.add(29), *frame_ptr.add(30), *frame_ptr.add(33))
        };
        {
            let _g = lock_diag();
            let mut con = Pl011DiagWriter;
            let (pid, tid) = super::query_pid_tid();
            if tid == 0 && pid != 0 {
                let _ = writeln!(con, "[df-arch-err] EL0 fault with current_task(cpu)==None! pid={} pc={:#x}", pid, elr);
            }
            let _ = writeln!(con, "[df-arch-ctx] pid={} tid={} pc={:#x} lr={:#x} sp={:#x} fp={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x8={:#x} x9={:#x} x11={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x}",
                pid, tid, elr, lr, sp, fp, x0, x1, x2, x3, x8, x9, x11, x19, x20, x21, x22);
            let pt = crate::paging::Aarch64PageTable::<4096>::from_active();
            let mut cur_fp = fp;
            let _ = write!(con, "[df-arch-bt] pid={}:", pid);
            for _ in 0..8 {
                if (cur_fp & 0xF) != 0 { break; }
                let Some(next_fp) = read_user_u64(&pt, cur_fp) else { break };
                let Some(ret_lr) = read_user_u64(&pt, cur_fp.saturating_add(8)) else { break };
                let _ = write!(con, " {:#x}", ret_lr);
                if next_fp <= cur_fp { break; }
                cur_fp = next_fp;
            }
            let _ = writeln!(con);
            if x8 >= 4096 && x8.checked_add(40).is_some_and(|e| e <= 0x0000_8000_0000_0000)
                && (x8 & 0xFFF) + 40 <= 4096 && (x8 & 7) == 0
                && let (Some(w0), Some(w1), Some(w2), Some(w3)) = (
                    read_user_u64(&pt, x8), read_user_u64(&pt, x8 + 8),
                    read_user_u64(&pt, x8 + 16), read_user_u64(&pt, x8 + 24),
                )
            {
                let _ = write!(con, "[df-arch-meta] pid={} m={:#x} prev={:#x} next={:#x} mem={:#x} masks={:#x}", pid, x8, w0, w1, w2, w3);
                if w2 >= 4096 && w2.checked_add(16).is_some_and(|e| e <= 0x0000_8000_0000_0000)
                    && (w2 & 0xFFF) + 16 <= 4096 && (w2 & 7) == 0
                    && let (Some(mw0), Some(mw1)) = (read_user_u64(&pt, w2), read_user_u64(&pt, w2 + 8))
                { let _ = write!(con, " mem_meta={:#x} mem_hdr={:#x}", mw0, mw1); }
                let _ = writeln!(con);
            }
        }
    }
    #[cfg(not(target_os = "none"))] let _ = elr;
}

#[inline]
fn select_probe_va(frame_ptr: *mut u64) -> u64 {
    if frame_ptr.is_null() { return 0; }
    let (x0, x8, x9) = unsafe { (*frame_ptr.add(0), *frame_ptr.add(8), *frame_ptr.add(9)) };
    #[cfg(target_os = "none")]
    if x8 >= 4096 && x8.checked_add(40).is_some_and(|e| e <= 0x0000_8000_0000_0000)
        && (x8 & 0xFFF) + 40 <= 4096 && (x8 & 7) == 0
        && let Some(meta_mem) = read_user_u64(&crate::paging::Aarch64PageTable::<4096>::from_active(), x8 + 16)
        && (4096..0x0000_8000_0000_0000).contains(&meta_mem)
    {
        return meta_mem;
    }
    #[cfg(not(target_os = "none"))]
    let _ = x8;
    if (4096..0x0000_8000_0000_0000).contains(&x0) { x0 }
    else if (4096..0x0000_8000_0000_0000).contains(&x9) { x9 }
    else { 0 }
}

/// Resolves an EL0 Data Abort (`EC=0x24`) or Instruction Abort (`EC=0x20`) through the
/// kernel demand-pager or `FaultHandlerRegister` (`28`) trampoline; falls back to
/// [`dinoforge_aarch64_user_fault`] (cleanly terminating the EL0 process without harming EL1).
///
/// # Safety
/// `frame_ptr` must point to the 800-byte EL0 trap frame (`x0..x30, elr_el1, spsr_el1, sp_el0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dinoforge_aarch64_el0_sync_fault(
    esr: u64,
    far: u64,
    elr: u64,
    frame_ptr: *mut u64,
) {
    let ec = ((esr >> 26) & 0x3F) as u32;
    if ec == EC_FP_ASIMD_TRAP {
        crate::arch::disarm_lazy_simd_trap_current_cpu();
        LAZY_SIMD_TRAP_COUNT.fetch_add(1, Ordering::Relaxed);
        let hook_addr = LAZY_SIMD_HOOK.load(Ordering::Acquire);
        if hook_addr != 0 {
            let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
            hook();
        }
        return;
    }
    let is_mem_abort = ec == EC_DATA_ABORT_LOWER_EL || ec == EC_INST_ABORT_LOWER_EL;
    let is_illegal = matches!(ec, EC_ILLEGAL_EXECUTION | 0x00 | EC_PC_ALIGNMENT | EC_SP_ALIGNMENT);
    if is_mem_abort || is_illegal {
        let is_write = ec == EC_DATA_ABORT_LOWER_EL && (esr & (1 << 6)) != 0;
        let is_exec = ec == EC_INST_ABORT_LOWER_EL;
        let dfsc = esr & 0x3F;
        let is_present = is_mem_abort && (0x0C..=0x0F).contains(&dfsc);
        let flags_bits = (is_write as u64)
            | ((is_exec as u64) << 1)
            | ((is_present as u64) << 2)
            | ((is_illegal as u64) << 3);

        let mut tramp = UserFaultTrampolineOut::default();
        let probe_va = select_probe_va(frame_ptr);
        let hook_addr = USER_PAGE_FAULT_HOOK.load(Ordering::Acquire);
        let rc = if !is_illegal && hook_addr != 0 {
            let hook: UserPageFaultHook = unsafe { core::mem::transmute(hook_addr as usize) };
            hook(far, elr, flags_bits, &mut tramp)
        } else {
            super::dinoforge_aarch64_syscall_trampoline(
                super::KERNEL_FAULT_SENTINEL, far, elr, flags_bits,
                &mut tramp as *mut UserFaultTrampolineOut as u64, probe_va, 0,
            )
        };
        if rc == 0 { return; }
        if rc == 1 && tramp.handler_va != 0 && !frame_ptr.is_null() {
            unsafe {
                let (orig_lr, orig_sp) = (*frame_ptr.add(30), *frame_ptr.add(33));
                let stack_base = if tramp.alt_stack_top != 0 { tramp.alt_stack_top } else { orig_sp } & !15;
                let ctx_size = core::mem::size_of::<UserFaultContext>() as u64;
                let ctx_ptr = stack_base.saturating_sub(ctx_size);
                let bounds_ok = stack_base >= 4096 + ctx_size && stack_base <= 0x0000_8000_0000_0000;
                let mut writable = bounds_ok && is_el0_range_writable(ctx_ptr, ctx_size);
                if !writable && tramp.alt_stack_top != 0 && bounds_ok {
                    let mut dummy = UserFaultTrampolineOut::default();
                    let dp = &mut dummy as *mut UserFaultTrampolineOut as u64;
                    let _ = super::dinoforge_aarch64_syscall_trampoline(super::KERNEL_FAULT_SENTINEL, ctx_ptr, elr, 1, dp, 0, 0);
                    let end_va = ctx_ptr + ctx_size - 1;
                    if (end_va & !0xFFF) != (ctx_ptr & !0xFFF) {
                        let _ = super::dinoforge_aarch64_syscall_trampoline(super::KERNEL_FAULT_SENTINEL, end_va, elr, 1, dp, 0, 0);
                    }
                    writable = is_el0_range_writable(ctx_ptr, ctx_size);
                }
                if !writable {
                    dump_user_fault_diag(elr, frame_ptr);
                    dinoforge_aarch64_user_fault(esr, far, elr);
                }
                #[cfg(target_os = "none")]
                if far < 4096 || super::query_pid_tid().1 == 0 {
                    dump_user_fault_diag(elr, frame_ptr);
                }
                #[cfg(not(target_os = "none"))]
                if far < 4096 { dump_user_fault_diag(elr, frame_ptr); }
                core::ptr::write(ctx_ptr as *mut UserFaultContext, UserFaultContext {
                    fault_va: far, fault_code: esr, pc: elr, sp: orig_sp, lr: orig_lr, _pad: 0,
                });
                *frame_ptr.add(0) = far;
                *frame_ptr.add(1) = esr;
                *frame_ptr.add(2) = elr;
                *frame_ptr.add(3) = ctx_ptr;
                *frame_ptr.add(31) = tramp.handler_va; // elr_el1 at byte offset 248 (31 * 8)
                *frame_ptr.add(33) = ctx_ptr; // sp_el0 at byte offset 264 (33 * 8)
            }
            return;
        }
    }

    dump_user_fault_diag(elr, frame_ptr);
    dinoforge_aarch64_user_fault(esr, far, elr)
}

/// Records an EL0 synchronous exception (Data Abort `EC=0x24`, Instruction Abort `EC=0x20`,
/// Illegal Execution `EC=0x0E`, alignment faults, etc.) and exits EL0 cleanly with `-EFAULT`.
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_user_fault(esr: u64, far: u64, elr: u64) -> ! {
    LAST_USER_ESR.store(esr, Ordering::Relaxed);
    LAST_USER_FAR.store(far, Ordering::Relaxed);
    LAST_USER_ELR.store(elr, Ordering::Release);
    USER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    super::exit_el0(super::EFAULT)
}

#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_el1_fault(esr: u64, far: u64, elr: u64) -> ! {
    LAST_EL1_ESR.store(esr, Ordering::Relaxed);
    LAST_EL1_FAR.store(far, Ordering::Relaxed);
    LAST_EL1_ELR.store(elr, Ordering::Release);
    EL1_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    #[cfg(target_os = "none")]
    {
        use core::fmt::Write;
        let _ = writeln!(Pl011DiagWriter, "[el1-fault] PANIC esr={:#x} far={:#x} elr={:#x}", esr, far, elr);
    }
    loop {
        #[cfg(target_os = "none")]
        unsafe {
            asm!("msr daifset, #0xf; wfi", options(nomem, nostack));
        }
        #[cfg(not(target_os = "none"))]
        core::hint::spin_loop();
    }
}
