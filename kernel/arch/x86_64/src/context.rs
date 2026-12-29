use crate::idt::XSAVE_AREA_SIZE;
#[cfg(target_arch = "x86_64")]
use core::arch::global_asm;
use kernel_hal::{Arch, TaskContext};

/// Callee-saved GPRs + 64-byte-aligned XSAVE area (x87 + SSE + AVX + AVX-512 = 2688B) for full
/// `-C target-cpu` SIMD-safe context switches without register clobbering.
#[repr(C, align(64))]
pub struct X86_64Context {
    pub rsp: u64,                     // offset 0
    pub rbx: u64,                     // offset 8
    pub rbp: u64,                     // offset 16
    pub r12: u64,                     // offset 24
    pub r13: u64,                     // offset 32
    pub r14: u64,                     // offset 40
    pub r15: u64,                     // offset 48
    pub rflags: u64,                  // offset 56
    pub xsave: [u8; XSAVE_AREA_SIZE], // offset 64 (64-byte aligned, 2688B!)
    pub kstack_top: u64,              // offset 2752 (for per-CPU TSS.rsp0 & PER_CPU.kernel_rsp)
    pub simd_dirty: u64,              // offset 2760 (lazy XSAVE/FXSAVE dirty tracking)
}

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
.global dinoforge_switch_context
dinoforge_switch_context:
    // rdi = old: *mut X86_64Context, rsi = new: *const X86_64Context
    mov [rdi + 0],  rsp
    mov [rdi + 8],  rbx
    mov [rdi + 16], rbp
    mov [rdi + 24], r12
    mov [rdi + 32], r13
    mov [rdi + 40], r14
    mov [rdi + 48], r15
    pushfq
    pop rax
    mov [rdi + 56], rax

    // Save x87/SSE/AVX/AVX-512 state into old->xsave (offset 64) with runtime guard
    clts
    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 40f
    cmp eax, 1
    je 41f
    jmp 42f
40:
    xor eax, eax
    mov [rdi + 64 + 512], rax
    mov [rdi + 64 + 520], rax
    mov [rdi + 64 + 528], rax
    mov [rdi + 64 + 536], rax
    mov [rdi + 64 + 544], rax
    mov [rdi + 64 + 552], rax
    mov [rdi + 64 + 560], rax
    mov [rdi + 64 + 568], rax
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xsave64 [rdi + 64]
    jmp 42f
41:
    fxsave64 [rdi + 64]
42:
    // Restore x87/SSE/AVX/AVX-512 state from new->xsave (offset 64)
    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 43f
    cmp eax, 1
    je 44f
    jmp 45f
43:
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xrstor64 [rsi + 64]
    jmp 45f
44:
    fxrstor64 [rsi + 64]
45:
    mov rax, [rsi + 56]
    push rax
    popfq
    mov rsp, [rsi + 0]
    mov rbx, [rsi + 8]
    mov rbp, [rsi + 16]
    mov r12, [rsi + 24]
    mov r13, [rsi + 32]
    mov r14, [rsi + 40]
    mov r15, [rsi + 48]
    ret

.global dinoforge_switch_context_gpr_only
dinoforge_switch_context_gpr_only:
    // Minimal-frame cooperative switch: callee-saved GPRs + RFLAGS ONLY (skips XSAVE/FXSAVE!).
    mov [rdi + 0],  rsp
    mov [rdi + 8],  rbx
    mov [rdi + 16], rbp
    mov [rdi + 24], r12
    mov [rdi + 32], r13
    mov [rdi + 40], r14
    mov [rdi + 48], r15
    pushfq
    pop rax
    mov [rdi + 56], rax

    mov rax, [rsi + 56]
    push rax
    popfq
    mov rsp, [rsi + 0]
    mov rbx, [rsi + 8]
    mov rbp, [rsi + 16]
    mov r12, [rsi + 24]
    mov r13, [rsi + 32]
    mov r14, [rsi + 40]
    mov r15, [rsi + 48]
    ret

.global dinoforge_save_xsave
dinoforge_save_xsave:
    clts
    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 50f
    cmp eax, 1
    je 51f
    ret
50:
    xor eax, eax
    mov [rdi + 64 + 512], rax
    mov [rdi + 64 + 520], rax
    mov [rdi + 64 + 528], rax
    mov [rdi + 64 + 536], rax
    mov [rdi + 64 + 544], rax
    mov [rdi + 64 + 552], rax
    mov [rdi + 64 + 560], rax
    mov [rdi + 64 + 568], rax
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xsave64 [rdi + 64]
    ret
51:
    fxsave64 [rdi + 64]
    ret

.global dinoforge_restore_xsave
dinoforge_restore_xsave:
    clts
    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 52f
    cmp eax, 1
    je 53f
    ret
52:
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xrstor64 [rdi + 64]
    ret
53:
    fxrstor64 [rdi + 64]
    ret

.global dinoforge_thread_trampoline
dinoforge_thread_trampoline:
    // r12 = fn(usize) -> !, r13 = arg
    // Stack is 16-byte aligned before `call` so SysV ABI rsp % 16 == 8 inside entry
    mov rdi, r13
    call r12
    2: cli
    hlt
    jmp 2b
"#
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    pub fn dinoforge_switch_context(old: *mut X86_64Context, new: *const X86_64Context);
    pub fn dinoforge_switch_context_gpr_only(old: *mut X86_64Context, new: *const X86_64Context);
    pub fn dinoforge_save_xsave(ctx: *mut X86_64Context);
    pub fn dinoforge_restore_xsave(ctx: *const X86_64Context);
    fn dinoforge_thread_trampoline();
}

#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn dinoforge_switch_context(_old: *mut X86_64Context, _new: *const X86_64Context) {}
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn dinoforge_switch_context_gpr_only(
    _old: *mut X86_64Context,
    _new: *const X86_64Context,
) {
}
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn dinoforge_save_xsave(_ctx: *mut X86_64Context) {}
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn dinoforge_restore_xsave(_ctx: *const X86_64Context) {}

impl TaskContext for X86_64Context {
    fn empty() -> Self {
        let mut ctx = Self {
            rsp: 0,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rflags: 0x002, // IF=0 until user iretq / ap_scheduler_loop enable_irqs
            xsave: [0; XSAVE_AREA_SIZE],
            kstack_top: crate::syscall::get_cpu_kernel_stack(
                crate::arch::X86_64Arch::cpu_id().0 as usize,
            ),
            simd_dirty: 0,
        };
        // Valid default XSAVE/FXSAVE image: x87 FCW=0x037F, MXCSR=0x1F80, XSTATE_BV=0b11 (x87+SSE)
        ctx.xsave[0] = 0x7F;
        ctx.xsave[1] = 0x03;
        ctx.xsave[24] = 0x80;
        ctx.xsave[25] = 0x1F;
        ctx.xsave[512] = 0x03;
        ctx
    }

    fn new_kernel_thread(entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        let mut ctx = Self::empty();
        // Align stack_top to 16 bytes, push return address = dinoforge_thread_trampoline
        // When switch_context executes `ret`, rsp becomes 16-byte aligned right at trampoline entry!
        let aligned_top = stack_top & !15;
        let sp = aligned_top - 8;
        #[cfg(target_arch = "x86_64")]
        unsafe {
            *(sp as *mut u64) = dinoforge_thread_trampoline as *const () as u64;
        }
        ctx.rsp = sp;
        ctx.r12 = entry as usize as u64;
        ctx.r13 = arg as u64;
        // Reserve the top 1024B of kstack for user_thread_trampoline/enter_ring3 framing so
        // SYSCALL/TSS.rsp0 trap frames never overlap the trampoline frame.
        ctx.kstack_top = aligned_top.saturating_sub(1024);
        ctx
    }

    #[inline]
    fn simd_dirty(&self) -> bool {
        self.simd_dirty != 0
    }

    #[inline]
    fn set_simd_dirty(&mut self, dirty: bool) {
        self.simd_dirty = dirty as u64;
    }
}
