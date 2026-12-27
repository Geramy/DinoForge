#[cfg(target_os = "none")]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::SyscallHandler;

/// POSIX `-EFAULT` exit code returned when EL0 faults cleanly back to EL1.
pub const EFAULT: isize = -14;

/// AArch64 `ESR_EL1.EC` (bits 31:26) exception class constants.
pub const EC_ILLEGAL_EXECUTION: u32 = 0x0E;
pub const EC_SVC64: u32 = 0x15;
pub const EC_INST_ABORT_LOWER_EL: u32 = 0x20;
pub const EC_PC_ALIGNMENT: u32 = 0x22;
pub const EC_DATA_ABORT_LOWER_EL: u32 = 0x24;
pub const EC_SP_ALIGNMENT: u32 = 0x26;

static SYSCALL_HANDLER: AtomicU64 = AtomicU64::new(0);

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

#[cfg(target_os = "none")]
#[repr(C)]
#[derive(Clone, Copy)]
struct El0ReturnState {
    kernel_sp: u64,
    kernel_lr: u64,
}

#[cfg(target_os = "none")]
static mut EL0_RETURN: El0ReturnState = El0ReturnState {
    kernel_sp: 0,
    kernel_lr: 0,
};

#[cfg(target_os = "none")]
global_asm!(
    r#"
.balign 2048
.global dinoforge_aarch64_vectors
dinoforge_aarch64_vectors:
    // 0x000: Current EL SP0 Sync/IRQ/FIQ/SError
    b dinoforge_el1_unhandled
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_el1_unhandled
    // 0x200: Current EL SPx Sync/IRQ/FIQ/SError
    .balign 128
    b dinoforge_el1_unhandled
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_el1_unhandled
    // 0x400: Lower EL (EL0) AArch64 Synchronous (SVC #0 + user faults), IRQ, FIQ, SError
    .balign 128
    b dinoforge_el0_sync_entry
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_el0_fault_trampoline
    // 0x600: Lower EL AArch32
    .balign 128
    b dinoforge_el0_fault_trampoline
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_aarch64_irq_entry
    .balign 128
    b dinoforge_el0_fault_trampoline

dinoforge_el1_unhandled:
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    b dinoforge_aarch64_el1_fault

dinoforge_el0_fault_trampoline:
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    b dinoforge_aarch64_user_fault

dinoforge_aarch64_irq_entry:
    // Save ALL GPRs + ELR_EL1 + SPSR_EL1 + SP_EL0 + full NEON q0..q31 across hardware IRQs/FIQs
    sub sp, sp, #784
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    mrs x11, sp_el0
    stp x30, x9,  [sp, #240]
    stp x10, x11, [sp, #256]
    stp q0,  q1,  [sp, #272]
    stp q2,  q3,  [sp, #304]
    stp q4,  q5,  [sp, #336]
    stp q6,  q7,  [sp, #368]
    stp q8,  q9,  [sp, #400]
    stp q10, q11, [sp, #432]
    stp q12, q13, [sp, #464]
    stp q14, q15, [sp, #496]
    stp q16, q17, [sp, #528]
    stp q18, q19, [sp, #560]
    stp q20, q21, [sp, #592]
    stp q22, q23, [sp, #624]
    stp q24, q25, [sp, #656]
    stp q26, q27, [sp, #688]
    stp q28, q29, [sp, #720]
    stp q30, q31, [sp, #752]

    bl dinoforge_aarch64_irq_handler

    ldp q0,  q1,  [sp, #272]
    ldp q2,  q3,  [sp, #304]
    ldp q4,  q5,  [sp, #336]
    ldp q6,  q7,  [sp, #368]
    ldp q8,  q9,  [sp, #400]
    ldp q10, q11, [sp, #432]
    ldp q12, q13, [sp, #464]
    ldp q14, q15, [sp, #496]
    ldp q16, q17, [sp, #528]
    ldp q18, q19, [sp, #560]
    ldp q20, q21, [sp, #592]
    ldp q22, q23, [sp, #624]
    ldp q24, q25, [sp, #656]
    ldp q26, q27, [sp, #688]
    ldp q28, q29, [sp, #720]
    ldp q30, q31, [sp, #752]
    ldp x10, x11, [sp, #256]
    ldp x30, x9,  [sp, #240]
    msr sp_el0, x11
    msr spsr_el1, x10
    msr elr_el1, x9
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #784
    eret

dinoforge_el0_sync_entry:
    // Save ALL EL0 GPRs + ELR_EL1 + SPSR_EL1 + SP_EL0 (272 bytes) + full NEON q0..q31 (512 bytes) = 784 bytes
    sub sp, sp, #784
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    mrs x11, sp_el0
    stp x30, x9,  [sp, #240]
    stp x10, x11, [sp, #256]
    stp q0,  q1,  [sp, #272]
    stp q2,  q3,  [sp, #304]
    stp q4,  q5,  [sp, #336]
    stp q6,  q7,  [sp, #368]
    stp q8,  q9,  [sp, #400]
    stp q10, q11, [sp, #432]
    stp q12, q13, [sp, #464]
    stp q14, q15, [sp, #496]
    stp q16, q17, [sp, #528]
    stp q18, q19, [sp, #560]
    stp q20, q21, [sp, #592]
    stp q22, q23, [sp, #624]
    stp q24, q25, [sp, #656]
    stp q26, q27, [sp, #688]
    stp q28, q29, [sp, #720]
    stp q30, q31, [sp, #752]

    // Check ESR_EL1.EC (bits 31:26) == 0x15 (SVC64); recover cleanly on Data/Inst Abort or Illegal Exec!
    mrs x9, esr_el1
    lsr x9, x9, #26
    cmp x9, #0x15
    b.ne dinoforge_el0_fault_trampoline

    // Call Rust dispatcher: extern "C" fn(nr, a0, a1, a2, a3, a4, a5) -> isize
    // On EL0 SVC entry: x8 = nr, x0..x5 = a0..a5
    // C ABI args: x0=nr, x1=a0, x2=a1, x3=a2, x4=a3, x5=a4, x6=a5
    ldp x1, x2, [sp, #0]    // a0, a1
    ldp x3, x4, [sp, #16]   // a2, a3
    ldp x5, x6, [sp, #32]   // a4, a5
    ldr x0, [sp, #64]       // nr (was x8)
    bl dinoforge_aarch64_syscall_trampoline

    // Write syscall return value into saved x0 slot
    str x0, [sp, #0]

    // Restore full NEON q0..q31 + ELR_EL1 + SPSR_EL1 + SP_EL0 + ALL GPRs and ERET to EL0
    ldp q0,  q1,  [sp, #272]
    ldp q2,  q3,  [sp, #304]
    ldp q4,  q5,  [sp, #336]
    ldp q6,  q7,  [sp, #368]
    ldp q8,  q9,  [sp, #400]
    ldp q10, q11, [sp, #432]
    ldp q12, q13, [sp, #464]
    ldp q14, q15, [sp, #496]
    ldp q16, q17, [sp, #528]
    ldp q18, q19, [sp, #560]
    ldp q20, q21, [sp, #592]
    ldp q22, q23, [sp, #624]
    ldp q24, q25, [sp, #656]
    ldp q26, q27, [sp, #688]
    ldp q28, q29, [sp, #720]
    ldp q30, q31, [sp, #752]
    ldp x10, x11, [sp, #256]
    ldp x30, x9,  [sp, #240]
    msr sp_el0, x11
    msr spsr_el1, x10
    msr elr_el1, x9
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldp x0,  x1,  [sp, #0]
    add sp, sp, #784
    eret

.global dinoforge_aarch64_enter_el0
dinoforge_aarch64_enter_el0:
    // x0 = entry_va, x1 = user_sp, x2 = &mut EL0_RETURN
    sub sp, sp, #96
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]

    mov x9, sp
    adr x10, dinoforge_aarch64_el0_return
    stp x9, x10, [x2, #0]

    // Enforce 16-byte SP_EL0 alignment + synchronize EL0 instruction cache
    and x1, x1, #-16
    dsb ish
    ic ialluis
    dsb ish
    isb

    msr sp_el0, x1
    msr elr_el1, x0
    mov x9, #0x300          // EL0t with I=0 and F=0 (GICv3 IRQ + Apple AIC FIQ enabled in EL0)
    msr spsr_el1, x9
    eret

.global dinoforge_aarch64_el0_return
dinoforge_aarch64_el0_return:
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    ret

.global dinoforge_aarch64_exit_el0
dinoforge_aarch64_exit_el0:
    // x0 = exit_code, x1 = &EL0_RETURN
    ldp x9, x10, [x1, #0]
    mov sp, x9
    br x10
"#
);

#[cfg(target_os = "none")]
unsafe extern "C" {
    fn dinoforge_aarch64_vectors();
    fn dinoforge_aarch64_enter_el0(
        entry_va: u64,
        user_sp: u64,
        ret_state: *mut El0ReturnState,
    ) -> isize;
    fn dinoforge_aarch64_exit_el0(exit_code: isize, ret_state: *const El0ReturnState) -> !;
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

/// Records an EL0 synchronous exception (Data Abort `EC=0x24`, Instruction Abort `EC=0x20`,
/// Illegal Execution `EC=0x0E`, alignment faults, etc.) and exits EL0 cleanly with `-EFAULT`.
#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_user_fault(esr: u64, far: u64, elr: u64) -> ! {
    LAST_USER_ESR.store(esr, Ordering::Relaxed);
    LAST_USER_FAR.store(far, Ordering::Relaxed);
    LAST_USER_ELR.store(elr, Ordering::Release);
    USER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    exit_el0(EFAULT)
}

#[unsafe(no_mangle)]
pub extern "C" fn dinoforge_aarch64_el1_fault(esr: u64, far: u64, elr: u64) -> ! {
    LAST_EL1_ESR.store(esr, Ordering::Relaxed);
    LAST_EL1_FAR.store(far, Ordering::Relaxed);
    LAST_EL1_ELR.store(elr, Ordering::Release);
    EL1_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    loop {
        #[cfg(target_os = "none")]
        unsafe {
            asm!("msr daifset, #0xf; wfi", options(nomem, nostack));
        }
        #[cfg(not(target_os = "none"))]
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_aarch64_syscall_trampoline(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    let f_addr = SYSCALL_HANDLER.load(Ordering::Acquire);
    if f_addr == 0 {
        return -38;
    }
    let handler: SyscallHandler = unsafe { core::mem::transmute(f_addr as usize) };
    handler(nr, a0, a1, a2, a3, a4, a5)
}

pub fn vector_table_addr() -> u64 {
    #[cfg(target_os = "none")]
    {
        dinoforge_aarch64_vectors as *const () as u64
    }
    #[cfg(not(target_os = "none"))]
    {
        0
    }
}

pub fn install_vectors() {
    #[cfg(target_os = "none")]
    {
        let vbar = dinoforge_aarch64_vectors as *const () as u64;
        unsafe {
            asm!("msr vbar_el1, {}; isb", in(reg) vbar, options(nomem, nostack));
        }
    }
}

pub fn init(handler: SyscallHandler) {
    SYSCALL_HANDLER.store(handler as usize as u64, Ordering::Release);
    install_vectors();
}

pub unsafe fn enter_el0(entry_va: u64, user_sp: u64) -> isize {
    #[cfg(target_os = "none")]
    unsafe {
        let saved = EL0_RETURN;
        let code = dinoforge_aarch64_enter_el0(entry_va, user_sp, &raw mut EL0_RETURN);
        EL0_RETURN = saved;
        code
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (entry_va, user_sp);
        EFAULT
    }
}

pub fn exit_el0(exit_code: isize) -> ! {
    #[cfg(target_os = "none")]
    unsafe {
        dinoforge_aarch64_exit_el0(exit_code, &raw const EL0_RETURN)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = exit_code;
        loop {
            core::hint::spin_loop();
        }
    }
}
