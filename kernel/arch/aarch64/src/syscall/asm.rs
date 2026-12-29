//! AArch64 `VBAR_EL1` vector table, EL0/IRQ context save-restore, and EL0 entry/exit stubs.

#[cfg(target_os = "none")]
use core::arch::global_asm;

#[cfg(target_os = "none")]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct El0ReturnState {
    pub(super) kernel_sp: u64,
    pub(super) kernel_lr: u64,
}

#[cfg(target_os = "none")]
pub(super) static mut EL0_RETURN: [El0ReturnState; super::MAX_CPUS] = [const {
    El0ReturnState {
        kernel_sp: 0,
        kernel_lr: 0,
    }
}; super::MAX_CPUS];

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
    // Save ALL GPRs + ELR_EL1 + SPSR_EL1 + SP_EL0 + full NEON q0..q31 + FPCR/FPSR across IRQs/FIQs (800 bytes)
    sub sp, sp, #800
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
    mrs x9, fpcr
    mrs x10, fpsr
    str x9, [sp, #784]
    str x10, [sp, #792]

    bl dinoforge_aarch64_irq_handler

    ldr x9, [sp, #784]
    ldr x10, [sp, #792]
    msr fpcr, x9
    msr fpsr, x10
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
    add sp, sp, #800
    eret

dinoforge_el0_sync_entry:
    // Save ALL EL0 GPRs + ELR_EL1 + SPSR_EL1 + SP_EL0 (272) + NEON q0..q31 (512) + FPCR/FPSR (16) = 800 bytes
    sub sp, sp, #800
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
    mrs x9, fpcr
    mrs x10, fpsr
    str x9, [sp, #784]
    str x10, [sp, #792]

    // Check ESR_EL1.EC (bits 31:26) == 0x15 (SVC64); else attempt demand-paging / fault trampoline
    mrs x9, esr_el1
    lsr x9, x9, #26
    cmp x9, #0x15
    b.ne 1f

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
    b 2f

1:
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    mov x3, sp
    bl dinoforge_aarch64_el0_sync_fault

2:
    // Restore FPCR/FPSR + full NEON q0..q31 + ELR_EL1 + SPSR_EL1 + SP_EL0 + ALL GPRs and ERET to EL0
    ldr x9, [sp, #784]
    ldr x10, [sp, #792]
    msr fpcr, x9
    msr fpsr, x10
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
    add sp, sp, #800
    eret

.global dinoforge_aarch64_enter_el0
dinoforge_aarch64_enter_el0:
    // x0 = entry_va, x1 = user_sp, x2 = &mut EL0_RETURN[cpu], x3 = user_arg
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
    mov x0, x3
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
    pub(super) fn dinoforge_aarch64_vectors();
    pub(super) fn dinoforge_aarch64_enter_el0(
        entry_va: u64,
        user_sp: u64,
        ret_state: *mut El0ReturnState,
        user_arg: u64,
    ) -> isize;
    pub(super) fn dinoforge_aarch64_exit_el0(exit_code: isize, ret_state: *const El0ReturnState) -> !;
}
