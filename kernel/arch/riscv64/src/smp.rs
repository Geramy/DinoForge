//! RISC-V SMP secondary hart bring-up (SBI HSM `hart_start` + real S-mode AP entry stub) and
//! `tp` user TLS storage.

use crate::sbi::sbi_call;
#[cfg(target_arch = "riscv64")]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError};

/// RISC-V SBI Hart State Management (HSM) extension ID (`"HSM"`).
pub const SBI_EXT_HSM: usize = 0x48534D;
/// SBI HSM `sbi_hart_start` function ID.
pub const SBI_HSM_HART_START: usize = 0;

const SBI_SUCCESS: isize = 0;
const SBI_ERR_INVALID_PARAM: isize = -3;
const SBI_ERR_ALREADY_AVAILABLE: isize = -6;
const SBI_ERR_INVALID_ADDRESS: isize = -9;

static AP_ENTRY_CALLBACK: AtomicU64 = AtomicU64::new(0);
static AP_ONLINE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Physical parameter block passed in `a1` (`opaque`) to [`dinoforge_riscv64_ap_entry`] via
/// SBI HSM `sbi_hart_start(hartid, start_addr, opaque)`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ApBootArgs {
    pub satp: u64,      // offset 0  (Sv48 satp value)
    pub stack_top: u64, // offset 8  (virtual stack top)
    pub stvec: u64,     // offset 16 (virtual trap vector address)
    pub entry_va: u64,  // offset 24 (virtual `extern "C" fn(hart_id: u64) -> !`)
}

#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
.balign 4
.global dinoforge_riscv64_ap_entry
dinoforge_riscv64_ap_entry:
    // SBI HSM entry contract: a0 = hart_id, a1 = physical pointer to ApBootArgs, satp = 0
    csrw sie, zero
    csrw sscratch, zero
    mv tp, a0
    mv s0, a0

    // Enable FPU (FS = Initial = 1 << 13) and SUM (1 << 18) in sstatus
    li t0, (1 << 13) | (1 << 18)
    csrs sstatus, t0

    // Load paging, stack, trap vector, and Rust entry from physical ApBootArgs
    ld t0, 0(a1)    // satp
    ld t1, 8(a1)    // stack_top
    ld t2, 16(a1)   // stvec
    ld t3, 24(a1)   // entry_va

    csrw stvec, t2
    csrw satp, t0
    sfence.vma zero, zero

    andi sp, t1, -16
    mv a0, s0       // hart_id
    jr t3
"#
);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    /// Assembly entry point for secondary RISC-V harts brought up via SBI HSM `sbi_hart_start`.
    pub fn dinoforge_riscv64_ap_entry(hart_id: u64, args_phys: u64) -> !;
}

/// Registers the Rust callback invoked by [`dinoforge_riscv64_ap_rust_entry`].
pub fn register_ap_entry(entry: fn(u64) -> !) {
    AP_ENTRY_CALLBACK.store(entry as usize as u64, Ordering::Release);
}

/// Returns the number of secondary RISC-V harts that have reached Rust AP entry.
pub fn ap_online_count() -> u64 {
    AP_ONLINE_COUNT.load(Ordering::Acquire)
}

/// Default Rust secondary-hart entry target (`ap_entry(hart_id)`) jumped to by [`dinoforge_riscv64_ap_entry`].
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_riscv64_ap_rust_entry(hart_id: u64) -> ! {
    crate::syscall::install_trap_vector();
    AP_ONLINE_COUNT.fetch_add(1, Ordering::Release);

    let cb = AP_ENTRY_CALLBACK.load(Ordering::Acquire);
    if cb != 0 {
        let entry: fn(u64) -> ! = unsafe { core::mem::transmute(cb as usize) };
        entry(hart_id);
    }

    loop {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("csrs sstatus, {}; wfi", in(reg) 1u64 << 1, options(nomem, nostack));
        }
        #[cfg(not(target_arch = "riscv64"))]
        core::hint::spin_loop();
    }
}

/// Captures the boot hart's active `satp` and trap vector into an [`ApBootArgs`] block.
pub fn prepare_ap_boot_args(stack_top: u64) -> ApBootArgs {
    #[cfg(target_arch = "riscv64")]
    let satp: u64 = {
        let s: u64;
        unsafe { asm!("csrr {}, satp", out(reg) s, options(nomem, nostack)) };
        s
    };
    #[cfg(not(target_arch = "riscv64"))]
    let satp: u64 = 0;

    ApBootArgs {
        satp,
        stack_top: stack_top & !15,
        stvec: crate::syscall::trap_vector_addr(),
        entry_va: dinoforge_riscv64_ap_rust_entry as *const () as u64,
    }
}

/// Invokes SBI HSM `sbi_hart_start(hartid, start_addr, opaque)` to start a secondary hart.
pub fn hart_start(hartid: usize, start_addr: u64, opaque: usize) -> Result<(), HalError> {
    if (start_addr & 0x3) != 0 {
        return Err(HalError::InvalidAlignment);
    }
    let (err, _) = sbi_call(
        SBI_EXT_HSM,
        SBI_HSM_HART_START,
        hartid,
        start_addr as usize,
        opaque,
    );
    match err {
        SBI_SUCCESS => Ok(()),
        SBI_ERR_INVALID_PARAM | SBI_ERR_INVALID_ADDRESS => Err(HalError::InvalidAlignment),
        SBI_ERR_ALREADY_AVAILABLE => Err(HalError::AlreadyMapped),
        _ => Err(HalError::Unsupported),
    }
}

/// Starts a secondary RISC-V hart (`core_id`) at physical address `entry_phys`.
pub fn start_secondary_core(core_id: CpuId, entry_phys: u64) -> Result<(), HalError> {
    hart_start(core_id.0 as usize, entry_phys, 0)
}

/// Writes the Thread-Local Storage pointer to the RISC-V `tp` (`x4`) register.
#[inline]
pub fn set_user_tls(base: u64) {
    crate::mark_user_tls_active(base != 0);
    #[cfg(target_arch = "riscv64")]
    unsafe {
        asm!("mv tp, {}", in(reg) base, options(nomem, nostack));
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = base;
    }
}

/// Reads the Thread-Local Storage pointer from the RISC-V `tp` (`x4`) register.
#[inline]
pub fn get_user_tls() -> u64 {
    #[cfg(target_arch = "riscv64")]
    {
        let base: u64;
        unsafe {
            asm!("mv {}, tp", out(reg) base, options(nomem, nostack));
        }
        base
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}
