use crate::idt::XSAVE_AREA_SIZE;
#[cfg(target_arch = "x86_64")]
use core::arch::global_asm;
use kernel_hal::TaskContext;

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

.global dinoforge_thread_trampoline
dinoforge_thread_trampoline:
    // r12 = fn(usize) -> !, r13 = arg
    // Stack is 16-byte aligned before `call` so SysV ABI rsp % 16 == 8 inside entry
    mov rdi, r13
    sti
    call r12
    2: cli
    hlt
    jmp 2b
"#
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    pub fn dinoforge_switch_context(old: *mut X86_64Context, new: *const X86_64Context);
    fn dinoforge_thread_trampoline();
}

#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn dinoforge_switch_context(_old: *mut X86_64Context, _new: *const X86_64Context) {}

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
            rflags: 0x202, // IF=1
            xsave: [0; XSAVE_AREA_SIZE],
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
        ctx
    }
}
