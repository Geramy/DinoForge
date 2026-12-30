//! AArch64 SMP secondary-core bring-up (PSCI `CPU_ON` `0xC400_0003` + real EL1 AP entry stub)
//! and `TPIDR_EL0` user TLS.

#[cfg(target_os = "none")]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError};
#[cfg(target_os = "none")]
use kernel_hal::{PageTable as _, VirtAddr};

/// ARM PSCI 64-bit `CPU_ON` function ID (DEN0022D).
pub const PSCI_CPU_ON_64: u64 = 0xC400_0003;

/// ARM PSCI status codes (DEN0022D).
pub const PSCI_SUCCESS: i64 = 0;
pub const PSCI_NOT_SUPPORTED: i64 = -1;
pub const PSCI_INVALID_PARAMETERS: i64 = -2;
pub const PSCI_DENIED: i64 = -3;
pub const PSCI_ALREADY_ON: i64 = -4;
pub const PSCI_ON_PENDING: i64 = -5;
pub const PSCI_INTERNAL_FAILURE: i64 = -6;
pub const PSCI_INVALID_ADDRESS: i64 = -9;

/// Decodes a raw PSCI return value (`x0`/`w0`) into `Result<(), HalError>`.
#[inline]
pub const fn decode_psci_status(raw: u64) -> Result<(), HalError> {
    match (raw as i32) as i64 {
        PSCI_SUCCESS => Ok(()),
        PSCI_INVALID_PARAMETERS | PSCI_INVALID_ADDRESS => Err(HalError::InvalidAlignment),
        PSCI_ALREADY_ON => Err(HalError::AlreadyMapped),
        PSCI_NOT_SUPPORTED | PSCI_DENIED | PSCI_ON_PENDING | PSCI_INTERNAL_FAILURE => {
            Err(HalError::Unsupported)
        }
        _ => Err(HalError::Unsupported),
    }
}

/// Conduit selector: `false` = `hvc #0` (QEMU `virt` / EL2 hypervisor), `true` = `smc #0` (TF-A).
static PSCI_USE_SMC: AtomicBool = AtomicBool::new(false);
static AP_ENTRY_CALLBACK: AtomicU64 = AtomicU64::new(0);
static AP_ONLINE_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static BSP_TTBR0: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "none")]
const MAX_CPUS: usize = crate::syscall::MAX_CPUS;

#[cfg(target_os = "none")]
#[repr(C, align(16))]
struct ApStack([u8; 32768]);

#[cfg(target_os = "none")]
static mut AP_STACKS: [ApStack; MAX_CPUS] = [const { ApStack([0; 32768]) }; MAX_CPUS];

#[cfg(target_os = "none")]
static mut AP_BOOT_ARGS: [ApBootArgs; MAX_CPUS] = [const {
    ApBootArgs {
        cpu_id: 0,
        stack_top: 0,
        vbar_el1: 0,
        mair_el1: 0,
        tcr_el1: 0,
        ttbr0_el1: 0,
        ttbr1_el1: 0,
        entry_va: 0,
    }
}; MAX_CPUS];

#[cfg(target_os = "none")]
#[repr(C, align(16384))]
struct BootTable([u64; 2048]);

#[cfg(target_os = "none")]
static mut AP_ID_L0: BootTable = BootTable([0; 2048]);
#[cfg(target_os = "none")]
static mut AP_ID_L1: BootTable = BootTable([0; 2048]);

#[cfg(target_os = "none")]
#[inline]
unsafe fn clean_dcache_range(addr: u64, len: usize) {
    let mut cur = addr & !63;
    let end = addr.saturating_add(len as u64);
    while cur < end {
        unsafe { asm!("dc cvac, {}", in(reg) cur, options(nostack, preserves_flags)) };
        cur += 64;
    }
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Physical parameter block passed in `x0` (`context_id`) to [`dinoforge_aarch64_ap_entry`] via
/// PSCI `CPU_ON`. Secondary cores read this before enabling the MMU, configure `VBAR_EL1`,
/// `MAIR_EL1`, `TCR_EL1`, `TTBR0_EL1`, `TTBR1_EL1`, `SP`, and branch into Rust `entry_va(cpu_id)`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ApBootArgs {
    pub cpu_id: u64,    // offset 0
    pub stack_top: u64, // offset 8  (virtual)
    pub vbar_el1: u64,  // offset 16 (virtual)
    pub mair_el1: u64,  // offset 24
    pub tcr_el1: u64,   // offset 32
    pub ttbr0_el1: u64, // offset 40 (physical)
    pub ttbr1_el1: u64, // offset 48 (physical)
    pub entry_va: u64,  // offset 56 (virtual `extern "C" fn(cpu_id: u64) -> !`)
}

#[cfg(target_os = "none")]
global_asm!(
    r#"
.balign 16
.global dinoforge_aarch64_ap_entry
dinoforge_aarch64_ap_entry:
    // x0 = physical pointer to ApBootArgs (passed as PSCI CPU_ON context_id)
    msr daifset, #0xf

    // Enable FP/NEON/ASIMD in EL1 and EL0 (CPACR_EL1.FPEN = 0b11)
    mrs x9, cpacr_el1
    orr x9, x9, #(3 << 20)
    msr cpacr_el1, x9
    isb

    // Load all boot parameters from physical ApBootArgs while MMU is still disabled
    ldp x19, x20, [x0, #0]    // x19 = cpu_id, x20 = stack_top
    ldp x21, x22, [x0, #16]   // x21 = vbar_el1, x22 = mair_el1
    ldp x23, x24, [x0, #32]   // x23 = tcr_el1, x24 = ttbr0_el1
    ldp x25, x26, [x0, #48]   // x25 = ttbr1_el1, x26 = entry_va

    // Install VBAR_EL1, MAIR_EL1, TCR_EL1, TTBR0_EL1, TTBR1_EL1 and invalidate TLB
    msr vbar_el1, x21
    msr mair_el1, x22
    msr tcr_el1, x23
    msr ttbr0_el1, x24
    msr ttbr1_el1, x25
    dsb sy
    tlbi vmalle1
    dsb sy
    isb

    // Enable MMU (M=bit 0), Data Cache (C=bit 2), Instruction Cache (I=bit 12)
    mrs x9, sctlr_el1
    orr x9, x9, #1
    orr x9, x9, #(1 << 2)
    orr x9, x9, #(1 << 12)
    msr sctlr_el1, x9
    dsb sy
    isb

    // Switch to virtual stack (16-byte aligned) and jump to Rust ap_entry(cpu_id)
    and x20, x20, #-16
    mov sp, x20
    mov x0, x19
    br x26
"#
);

#[cfg(target_os = "none")]
unsafe extern "C" {
    /// Physical/virtual assembly entry point for secondary AArch64 cores brought up via PSCI `CPU_ON`.
    pub fn dinoforge_aarch64_ap_entry(args_phys: u64) -> !;
}

/// Registers the Rust callback invoked by [`dinoforge_aarch64_ap_rust_entry`].
pub fn register_ap_entry(entry: fn(u64) -> !) {
    AP_ENTRY_CALLBACK.store(entry as usize as u64, Ordering::Release);
}

/// Returns the number of secondary AArch64 cores that have reached Rust AP entry.
pub fn ap_online_count() -> u64 {
    AP_ONLINE_COUNT.load(Ordering::Acquire)
}

/// Default Rust secondary-core entry target (`ap_entry(cpu_id)`) jumped to by [`dinoforge_aarch64_ap_entry`].
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_ap_rust_entry(cpu_id: u64) -> ! {
    #[cfg(target_os = "none")]
    {
        let ttbr0 = BSP_TTBR0.load(Ordering::Acquire);
        unsafe {
            asm!("dsb ish; msr ttbr0_el1, {}; isb; tlbi vmalle1is; dsb ish; isb", in(reg) ttbr0, options(nostack));
        }
    }
    crate::arch::normalize_cpu_sysregs();
    crate::syscall::install_vectors();
    crate::gic::init_secondary_cpu_gic_and_timer(cpu_id);
    AP_ONLINE_COUNT.fetch_add(1, Ordering::Release);

    let cb = AP_ENTRY_CALLBACK.load(Ordering::Acquire);
    if cb != 0 {
        let entry: fn(u64) -> ! = unsafe { core::mem::transmute(cb as usize) };
        entry(cpu_id);
    }

    crate::syscall::invoke_kernel_ap_idle(cpu_id);
}

/// Captures the BSP's current `VBAR_EL1`, `MAIR_EL1`, `TCR_EL1`, `TTBR0_EL1`, `TTBR1_EL1` into an
/// [`ApBootArgs`] block ready for a secondary core with `cpu_id` and `stack_top`.
pub fn prepare_ap_boot_args(cpu_id: u64, stack_top: u64) -> ApBootArgs {
    #[cfg(target_os = "none")]
    let (vbar, mair, tcr, ttbr0, ttbr1) = unsafe {
        let (vbar, mair, tcr, ttbr0, ttbr1): (u64, u64, u64, u64, u64);
        asm!("mrs {}, vbar_el1", out(reg) vbar, options(nomem, nostack));
        asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack));
        asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
        asm!("mrs {}, ttbr0_el1", out(reg) ttbr0, options(nomem, nostack));
        asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack));
        (vbar, mair, tcr, ttbr0, ttbr1)
    };
    #[cfg(not(target_os = "none"))]
    let (vbar, mair, tcr, ttbr0, ttbr1) = (0, 0, 0, 0, 0);

    ApBootArgs {
        cpu_id,
        stack_top: stack_top & !15,
        vbar_el1: vbar,
        mair_el1: mair,
        tcr_el1: tcr,
        ttbr0_el1: ttbr0,
        ttbr1_el1: ttbr1,
        entry_va: dinoforge_aarch64_ap_rust_entry as *const () as u64,
    }
}

/// Configures whether PSCI calls use `smc #0` (`true`) or `hvc #0` (`false`, default).
pub fn set_psci_use_smc(use_smc: bool) {
    PSCI_USE_SMC.store(use_smc, Ordering::Release);
}

/// Returns `true` when PSCI calls use `smc #0` instead of `hvc #0`.
#[inline]
pub fn is_psci_use_smc() -> bool {
    PSCI_USE_SMC.load(Ordering::Acquire)
}

/// Invokes PSCI `CPU_ON` (`0xC400_0003`) via the configured HVC/SMC conduit.
pub fn psci_cpu_on(target_mpidr: u64, entry_phys: u64, context_id: u64) -> Result<(), HalError> {
    if (entry_phys & 0x3) != 0 {
        return Err(HalError::InvalidAlignment);
    }

    #[cfg(target_os = "none")]
    {
        let raw_ret: u64;
        if PSCI_USE_SMC.load(Ordering::Acquire) {
            unsafe {
                asm!(
                    "smc #0",
                    inout("x0") PSCI_CPU_ON_64 => raw_ret, inout("x1") target_mpidr => _,
                    inout("x2") entry_phys => _, inout("x3") context_id => _,
                    lateout("x4") _, lateout("x5") _, lateout("x6") _, lateout("x7") _,
                    options(nostack)
                );
            }
        } else {
            unsafe {
                asm!(
                    "hvc #0",
                    inout("x0") PSCI_CPU_ON_64 => raw_ret, inout("x1") target_mpidr => _,
                    inout("x2") entry_phys => _, inout("x3") context_id => _,
                    lateout("x4") _, lateout("x5") _, lateout("x6") _, lateout("x7") _,
                    options(nostack)
                );
            }
        }
        decode_psci_status(raw_ret)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (target_mpidr, context_id);
        Err(HalError::Unsupported)
    }
}

/// Starts a secondary AArch64 core identified by `core_id` (MPIDR Aff0) at `entry_phys`.
///
/// When `entry_phys == 0`, builds an identity-mapped bootstrap `TTBR0` covering
/// [`dinoforge_aarch64_ap_entry`], prepares per-CPU [`ApBootArgs`] and a 16 KiB stack,
/// cleans D-cache lines to PoC, and invokes PSCI `CPU_ON`.
pub fn start_secondary_core_ps<const PAGE_SIZE_BYTES: usize>(
    core_id: CpuId,
    entry_phys: u64,
) -> Result<(), HalError> {
    if entry_phys != 0 {
        return psci_cpu_on(core_id.0 as u64, entry_phys, 0);
    }

    #[cfg(target_os = "none")]
    {
        const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
        let pt = crate::paging::Aarch64PageTable::<PAGE_SIZE_BYTES>::from_active();
        let va_to_pa = |va: u64| -> u64 {
            if let Some(pa) = pt.translate(VirtAddr::new(va)) {
                pa.as_u64()
            } else if va >= HHDM_OFFSET && va < 0xffff_ffff_0000_0000 {
                va - HHDM_OFFSET
            } else {
                va
            }
        };

        let entry_va = dinoforge_aarch64_ap_entry as *const () as usize as u64;
        let real_entry_phys = va_to_pa(entry_va);
        if real_entry_phys >= HHDM_OFFSET || (real_entry_phys & 0x3) != 0 {
            return Err(HalError::NotMapped);
        }

        let idx = (core_id.0 as usize).min(MAX_CPUS - 1);
        let stack_top = unsafe { (&raw const AP_STACKS[idx].0) as usize as u64 + 32768 };
        let mut args = prepare_ap_boot_args(core_id.0 as u64, stack_top);
        BSP_TTBR0.store(args.ttbr0_el1, Ordering::Release);

        // Build minimal identity TTBR0 so instructions immediately following SCTLR.M=1 fetch safely.
        let (l0_pa, l1_pa, args_phys) = unsafe {
            let l0_pa = va_to_pa((&raw const AP_ID_L0.0) as usize as u64);
            let l1_pa = va_to_pa((&raw const AP_ID_L1.0) as usize as u64);
            let l0 = &mut *(&raw mut AP_ID_L0.0);
            let l1 = &mut *(&raw mut AP_ID_L1.0);
            l0.fill(0);
            l1.fill(0);
            if PAGE_SIZE_BYTES == 16384 {
                let l1_idx = ((real_entry_phys >> 36) & 0x7FF) as usize;
                let l2_idx = ((real_entry_phys >> 25) & 0x7FF) as usize;
                l0[l1_idx] = (l1_pa & 0x0000_FFFF_FFFF_C000) | 0b11;
                let block_base = real_entry_phys & !((1u64 << 25) - 1);
                l1[l2_idx] = block_base | (0b11 << 8) | (1 << 10) | 0b01;
            } else {
                let l0_idx = ((real_entry_phys >> 39) & 0x1FF) as usize;
                let l1_idx = ((real_entry_phys >> 30) & 0x1FF) as usize;
                l0[l0_idx] = (l1_pa & 0x0000_FFFF_FFFF_F000) | 0b11;
                let block_base = real_entry_phys & !((1u64 << 30) - 1);
                l1[l1_idx] = block_base | (0b11 << 8) | (1 << 10) | 0b01;
            }
            args.ttbr0_el1 = l0_pa;
            AP_BOOT_ARGS[idx] = args;

            clean_dcache_range((&raw const AP_ID_L0.0) as usize as u64, 16384);
            clean_dcache_range((&raw const AP_ID_L1.0) as usize as u64, 16384);
            clean_dcache_range(
                (&raw const AP_BOOT_ARGS[idx]) as usize as u64,
                core::mem::size_of::<ApBootArgs>(),
            );
            let args_phys = va_to_pa((&raw const AP_BOOT_ARGS[idx]) as usize as u64);
            (l0_pa, l1_pa, args_phys)
        };
        let _ = (l0_pa, l1_pa);
        let before = ap_online_count();
        psci_cpu_on(core_id.0 as u64, real_entry_phys, args_phys)?;
        for _ in 0..2_000_000u32 {
            if ap_online_count() > before {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = core_id;
        Err(HalError::Unsupported)
    }
}

/// Starts a secondary AArch64 core identified by `core_id` (MPIDR Aff0) at `entry_phys`.
pub fn start_secondary_core(core_id: CpuId, entry_phys: u64) -> Result<(), HalError> {
    start_secondary_core_ps::<4096>(core_id, entry_phys)
}

/// Writes the EL0 Thread-Local Storage base pointer to `TPIDR_EL0`.
#[inline]
pub fn set_user_tls(base: u64) {
    #[cfg(target_os = "none")]
    unsafe {
        asm!("msr tpidr_el0, {}; isb", in(reg) base, options(nomem, nostack));
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = base;
    }
}

/// Reads the EL0 Thread-Local Storage base pointer from `TPIDR_EL0`.
#[inline]
pub fn get_user_tls() -> u64 {
    #[cfg(target_os = "none")]
    {
        let base: u64;
        unsafe {
            asm!("mrs {}, tpidr_el0", out(reg) base, options(nomem, nostack));
        }
        base
    }
    #[cfg(not(target_os = "none"))]
    {
        0
    }
}
