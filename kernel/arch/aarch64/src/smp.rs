//! AArch64 SMP secondary-core bring-up (PSCI `CPU_ON` `0xC400_0003` + real EL1 AP entry stub)
//! and `TPIDR_EL0` user TLS.

#[cfg(target_os = "none")]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError};

/// ARM PSCI 64-bit `CPU_ON` function ID (DEN0022D).
pub const PSCI_CPU_ON_64: u64 = 0xC400_0003;

#[cfg(target_os = "none")]
const PSCI_SUCCESS: i64 = 0;
#[cfg(target_os = "none")]
const PSCI_INVALID_PARAMETERS: i64 = -2;
#[cfg(target_os = "none")]
const PSCI_ALREADY_ON: i64 = -4;
#[cfg(target_os = "none")]
const PSCI_INVALID_ADDRESS: i64 = -9;

/// Conduit selector: `false` = `hvc #0` (QEMU `virt` / EL2 hypervisor), `true` = `smc #0` (TF-A).
static PSCI_USE_SMC: AtomicBool = AtomicBool::new(false);
static AP_ENTRY_CALLBACK: AtomicU64 = AtomicU64::new(0);
static AP_ONLINE_COUNT: AtomicU64 = AtomicU64::new(0);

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
    crate::syscall::install_vectors();
    AP_ONLINE_COUNT.fetch_add(1, Ordering::Release);

    let cb = AP_ENTRY_CALLBACK.load(Ordering::Acquire);
    if cb != 0 {
        let entry: fn(u64) -> ! = unsafe { core::mem::transmute(cb as usize) };
        entry(cpu_id);
    }

    loop {
        #[cfg(target_os = "none")]
        unsafe {
            asm!("msr daifclr, #2; wfi", options(nomem, nostack));
        }
        #[cfg(not(target_os = "none"))]
        core::hint::spin_loop();
    }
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

/// Invokes PSCI `CPU_ON` (`0xC400_0003`) via the configured HVC/SMC conduit.
pub fn psci_cpu_on(target_mpidr: u64, entry_phys: u64, context_id: u64) -> Result<(), HalError> {
    if (entry_phys & 0x3) != 0 {
        return Err(HalError::InvalidAlignment);
    }

    #[cfg(target_os = "none")]
    {
        let ret: i64;
        if PSCI_USE_SMC.load(Ordering::Acquire) {
            unsafe {
                asm!(
                    "smc #0",
                    inout("x0") PSCI_CPU_ON_64 => ret,
                    inout("x1") target_mpidr => _,
                    inout("x2") entry_phys => _,
                    inout("x3") context_id => _,
                    lateout("x4") _,
                    lateout("x5") _,
                    lateout("x6") _,
                    lateout("x7") _,
                    options(nomem, nostack)
                );
            }
        } else {
            unsafe {
                asm!(
                    "hvc #0",
                    inout("x0") PSCI_CPU_ON_64 => ret,
                    inout("x1") target_mpidr => _,
                    inout("x2") entry_phys => _,
                    inout("x3") context_id => _,
                    lateout("x4") _,
                    lateout("x5") _,
                    lateout("x6") _,
                    lateout("x7") _,
                    options(nomem, nostack)
                );
            }
        }

        match ret {
            PSCI_SUCCESS => Ok(()),
            PSCI_INVALID_PARAMETERS | PSCI_INVALID_ADDRESS => Err(HalError::InvalidAlignment),
            PSCI_ALREADY_ON => Err(HalError::AlreadyMapped),
            _ => Err(HalError::Unsupported),
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (target_mpidr, context_id);
        Err(HalError::Unsupported)
    }
}

/// Starts a secondary AArch64 core identified by `core_id` (MPIDR Aff0) at `entry_phys`.
pub fn start_secondary_core(core_id: CpuId, entry_phys: u64) -> Result<(), HalError> {
    psci_cpu_on(core_id.0 as u64, entry_phys, 0)
}

/// Writes the EL0 Thread-Local Storage base pointer to `TPIDR_EL0`.
#[inline]
pub fn set_user_tls(base: u64) {
    #[cfg(target_os = "none")]
    unsafe {
        asm!("msr tpidr_el0, {}", in(reg) base, options(nomem, nostack));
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
