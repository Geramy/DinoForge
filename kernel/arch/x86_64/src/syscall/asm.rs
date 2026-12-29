//! Low-level x86_64 `SYSCALL`/`SYSRETQ` and Ring-3 `IRETQ` assembly trampolines.

#[cfg(target_arch = "x86_64")]
use core::arch::global_asm;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct PerCpuSyscallState {
    pub(super) kernel_rsp: u64,     // offset 0
    pub(super) saved_user_rsp: u64, // offset 8
    pub(super) return_rsp: u64,     // offset 16 (saved kernel rsp for enter_userspace return on TaskExit)
    pub(super) return_rip: u64,     // offset 24
    pub(super) exit_code: i64,      // offset 32
}

impl PerCpuSyscallState {
    pub(super) const fn empty() -> Self {
        Self {
            kernel_rsp: 0,
            saved_user_rsp: 0,
            return_rsp: 0,
            return_rip: 0,
            exit_code: 0,
        }
    }
}

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
.global dinoforge_syscall_entry
dinoforge_syscall_entry:
    // On SYSCALL entry:
    //   rax = nr, rdi/rsi/rdx/r10/r8/r9 = a0..a5
    //   rcx = user RIP, r11 = user RFLAGS, rsp = user RSP
    swapgs
    mov gs:[8], rsp
    mov rsp, gs:[0]
    push qword ptr gs:[8]   // user RSP
    swapgs                  // keep IA32_KERNEL_GS_BASE == &PER_CPU[cpu] inside kernel

    // Preserve user return frame + ALL user GPRs (never leak kernel register values to Ring 3!)
    push rcx                // user RIP
    push r11                // user RFLAGS
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    push rdi
    push rsi
    push rdx
    push r8
    push r9
    push r10

    // Save x87/SSE/AVX/AVX-512 state into 64-byte aligned stack slot (2688B) with runtime guard
    mov rbx, rsp
    sub rsp, 2752
    and rsp, -64
    mov [rsp + 2688], rbx
    mov r12, rax
    mov r13, rdx
    mov rax, cr0
    mov [rsp + 2696], rax
    test al, 8
    jnz 32f
    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 30f
    cmp eax, 1
    je 31f
    jmp 32f
30:
    xor ecx, ecx
    mov [rsp + 512], rcx
    mov [rsp + 520], rcx
    mov [rsp + 528], rcx
    mov [rsp + 536], rcx
    mov [rsp + 544], rcx
    mov [rsp + 552], rcx
    mov [rsp + 560], rcx
    mov [rsp + 568], rcx
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xsave64 [rsp]
    jmp 32f
31:
    fxsave64 [rsp]
32:
    mov rax, r12
    mov rdx, r13

    // Call Rust dispatcher: extern "C" fn(nr, a0, a1, a2, a3, a4, a5) -> isize
    // SysV args: rdi=nr, rsi=a0, rdx=a1, rcx=a2, r8=a3, r9=a4, [rsp]=a5
    // Currently: rax=nr, rdi=a0, rsi=a1, rdx=a2, r10=a3, r8=a4, r9=a5
    sub rsp, 16
    mov [rsp], r9           // 7th arg (a5) on stack
    mov r9, r8              // 6th arg = a4
    mov r8, r10             // 5th arg = a3
    mov rcx, rdx            // 4th arg = a2
    mov rdx, rsi            // 3rd arg = a1
    mov rsi, rdi            // 2nd arg = a0
    mov rdi, rax            // 1st arg = nr
    call dinoforge_rust_syscall_trampoline
    add rsp, 16

    // Restore x87/SSE/AVX/AVX-512 state with runtime guard (safe under CR0.TS lazy SIMD)
    mov r12, rax
    test byte ptr [rsp + 2696], 8
    jnz 35f
    mov rax, cr0
    mov [rsp + 2704], rax
    test al, 8
    jz 36f
    clts
36:
    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 33f
    cmp eax, 1
    je 34f
    jmp 35f
33:
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xrstor64 [rsp]
    jmp 35f
34:
    fxrstor64 [rsp]
35:
    test byte ptr [rsp + 2696], 8
    jnz 37f
    test byte ptr [rsp + 2704], 8
    jz 37f
    mov rax, [rsp + 2704]
    mov cr0, rax
37:
    mov rax, r12

    mov rsp, [rsp + 2688]
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rsi
    pop rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop r11                 // user RFLAGS
    pop rcx                 // user RIP
    pop rsp                 // user RSP
    sysretq

.global dinoforge_enter_ring3
dinoforge_enter_ring3:
    // rdi = user_rip, rsi = user_rsp, rdx = &mut PER_CPU[cpu], rcx = user_arg
    pushfq
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov [rdx + 16], rsp
    lea rax, [rip + dinoforge_ring3_return]
    mov [rdx + 24], rax

    // Construct IRETQ frame for Ring 3: SS, RSP, RFLAGS (IF=1), CS, RIP
    push 0x1B               // USER_DS (0x18 | 3)
    push rsi                // user RSP
    push 0x202              // RFLAGS (IF=1)
    push 0x23               // USER_CS (0x20 | 3)
    push rdi                // user RIP
    mov rdi, rcx            // arg0 for ThreadCreate entry
    iretq

.global dinoforge_ring3_return
dinoforge_ring3_return:
    // Returned here cleanly from TaskExit syscall (rax = exit_code)
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    popfq
    ret

.global dinoforge_enter_ring3_sched
dinoforge_enter_ring3_sched:
    // rdi = user_rip, rsi = user_rsp, rdx = user_arg
    // Scheduled tasks exit via KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL -> handle_task_exit and never
    // return through dinoforge_ring3_return, so PER_CPU[cpu].return_rsp/return_rip stay intact for PID 1.
    push 0x1B               // USER_DS (0x18 | 3)
    push rsi                // user RSP
    push 0x202              // RFLAGS (IF=1)
    push 0x23               // USER_CS (0x20 | 3)
    push rdi                // user RIP
    mov rdi, rdx            // arg0 for ThreadCreate entry
    iretq

.global dinoforge_exit_ring3_to_kernel
dinoforge_exit_ring3_to_kernel:
    // rdi = exit_code, rsi = &PER_CPU[cpu]
    mov rax, rdi
    mov rsp, [rsi + 16]
    mov rcx, [rsi + 24]
    jmp rcx
"#
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    pub(super) fn dinoforge_syscall_entry();
    pub(super) fn dinoforge_enter_ring3(
        user_rip: u64,
        user_rsp: u64,
        per_cpu: *mut PerCpuSyscallState,
        user_arg: u64,
    ) -> isize;
    pub(super) fn dinoforge_enter_ring3_sched(user_rip: u64, user_rsp: u64, user_arg: u64)
        -> isize;
    pub(super) fn dinoforge_exit_ring3_to_kernel(
        exit_code: isize,
        per_cpu: *const PerCpuSyscallState,
    ) -> !;
}
