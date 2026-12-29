//! RISC-V S-mode / U-mode `stvec` trap & `ecall`/`sret` syscall trampoline.
//!
//! Guarantees:
//! - Invariant: `sscratch == kernel_sp` ONLY while executing in U-mode; `sscratch == 0` in S-mode.
//! - On trap exit, inspects `sstatus.SPP` (bit 8) and ONLY performs `csrrw sp, sscratch, sp` when
//!   returning to U-mode (`SPP == 0`), keeping kernel `sp` intact on S-mode trap returns (`SPP == 1`).
//! - Saves and restores full FPU state (`f0..f31`, `fcsr`) when `sstatus.FS != 0`.
//! - Recovers cleanly from U-mode page faults & illegal instructions (`scause == 2, 12, 13, 15`)
//!   with `-EFAULT` instead of looping forever.

mod asm;

#[cfg(target_arch = "riscv64")]
use core::arch::asm as arch_asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::SyscallHandler;

/// POSIX `-EFAULT` exit code returned when U-mode faults cleanly back to S-mode.
pub const EFAULT: isize = -14;

/// RISC-V exception / interrupt cause codes (`scause & 0x7FFF_FFFF_FFFF_FFFF`).
pub const CAUSE_ILLEGAL_INSTRUCTION: u64 = 2;
pub const CAUSE_USER_ECALL: u64 = 8;
pub const CAUSE_INST_PAGE_FAULT: u64 = 12;
pub const CAUSE_LOAD_PAGE_FAULT: u64 = 13;
pub const CAUSE_STORE_PAGE_FAULT: u64 = 15;

pub const IRQ_SUPERVISOR_TIMER: u64 = 5;
pub const IRQ_SUPERVISOR_EXTERNAL: u64 = 9;

static SYSCALL_HANDLER: AtomicU64 = AtomicU64::new(0);

static LAST_FAULT_SCAUSE: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_SEPC: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_STVAL: AtomicU64 = AtomicU64::new(0);
static USER_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static KERNEL_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);

/// Diagnostic record for the most recent RISC-V exception/fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiscvFaultRecord {
    pub scause: u64,
    pub sepc: u64,
    pub stval: u64,
}

#[repr(C)]
pub struct TrapFrame {
    pub regs: [u64; 30], // ra..t6 (a0 = index 8, a7 = index 15) — offset 0..240
    pub sepc: u64,       // offset 240
    pub sstatus: u64,    // offset 248
    pub scause: u64,     // offset 256
    pub user_sp: u64,    // offset 264
    pub stval: u64,      // offset 272
    pub fregs: [u64; 32], // offset 280..536 (f0..f31)
    pub fcsr: u64,       // offset 536..544
}

/// Returns diagnostics for the most recent RISC-V trap fault.
pub fn last_fault() -> RiscvFaultRecord {
    RiscvFaultRecord {
        scause: LAST_FAULT_SCAUSE.load(Ordering::Acquire),
        sepc: LAST_FAULT_SEPC.load(Ordering::Acquire),
        stval: LAST_FAULT_STVAL.load(Ordering::Acquire),
    }
}

pub fn user_fault_count() -> u64 {
    USER_FAULT_COUNT.load(Ordering::Relaxed)
}

pub fn kernel_fault_count() -> u64 {
    KERNEL_FAULT_COUNT.load(Ordering::Relaxed)
}

fn record_fault(scause: u64, sepc: u64, stval: u64) {
    LAST_FAULT_SCAUSE.store(scause, Ordering::Relaxed);
    LAST_FAULT_SEPC.store(sepc, Ordering::Relaxed);
    LAST_FAULT_STVAL.store(stval, Ordering::Release);
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_riscv64_trap_rust(tf: &mut TrapFrame) {
    let is_irq = (tf.scause >> 63) != 0;
    let code = tf.scause & 0x7FFF_FFFF_FFFF_FFFF;

    if is_irq {
        match code {
            IRQ_SUPERVISOR_TIMER => {
                crate::sbi::on_timer_irq();
            }
            IRQ_SUPERVISOR_EXTERNAL => {
                crate::sbi::handle_external_irq();
            }
            _ => {}
        }
        return;
    }

    let from_umode = (tf.sstatus & (1 << 8)) == 0;

    if code == CAUSE_USER_ECALL {
        // U-mode ECALL syscall: a7 = nr, a0..a5 = args
        tf.sepc += 4;
        let f_addr = SYSCALL_HANDLER.load(Ordering::Acquire);
        let ret = if f_addr == 0 {
            -38
        } else {
            let handler: SyscallHandler = unsafe { core::mem::transmute(f_addr as usize) };
            handler(
                tf.regs[15], // a7 = nr
                tf.regs[8],  // a0
                tf.regs[9],  // a1
                tf.regs[10], // a2
                tf.regs[11], // a3
                tf.regs[12], // a4
                tf.regs[13], // a5
            )
        };
        tf.regs[8] = ret as u64;
        return;
    }

    record_fault(tf.scause, tf.sepc, tf.stval);

    // U-mode illegal instruction (2) / inst, load, store page faults (12, 13, 15) / any other U-mode fault
    if from_umode {
        USER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
        let _ = matches!(
            code,
            CAUSE_ILLEGAL_INSTRUCTION
                | CAUSE_INST_PAGE_FAULT
                | CAUSE_LOAD_PAGE_FAULT
                | CAUSE_STORE_PAGE_FAULT
        );
        exit_umode(EFAULT);
    }

    // S-mode synchronous fault: halt safely after recording diagnostics
    KERNEL_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    loop {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            arch_asm!("csrc sstatus, {}; wfi", in(reg) 1u64 << 1, options(nomem, nostack));
        }
        #[cfg(not(target_arch = "riscv64"))]
        core::hint::spin_loop();
    }
}

pub fn trap_vector_addr() -> u64 {
    #[cfg(target_arch = "riscv64")]
    {
        asm::trap_vector_ptr()
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

pub fn install_trap_vector() {
    #[cfg(target_arch = "riscv64")]
    {
        let addr = asm::trap_vector_ptr();
        unsafe {
            arch_asm!("csrw stvec, {}; csrw sscratch, zero", in(reg) addr, options(nomem, nostack));
        }
    }
}

pub fn init(handler: SyscallHandler) {
    SYSCALL_HANDLER.store(handler as usize as u64, Ordering::Release);
    install_trap_vector();
}

pub unsafe fn enter_umode(entry_va: u64, user_sp: u64) -> isize {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        asm::enter_umode_raw(entry_va, user_sp)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = (entry_va, user_sp);
        EFAULT
    }
}

pub fn exit_umode(exit_code: isize) -> ! {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        asm::exit_umode_raw(exit_code)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = exit_code;
        loop {
            core::hint::spin_loop();
        }
    }
}
