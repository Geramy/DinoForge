use crate::gdt;
#[cfg(target_arch = "x86_64")]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

const IA32_EFER_MSR: u32 = 0xC000_0080;
const IA32_STAR_MSR: u32 = 0xC000_0081;
const IA32_LSTAR_MSR: u32 = 0xC000_0082;
const IA32_FMASK_MSR: u32 = 0xC000_0084;
const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

pub type SyscallHandlerFn = extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> isize;

#[repr(C)]
struct PerCpuSyscallState {
    kernel_rsp: u64,      // offset 0
    saved_user_rsp: u64,  // offset 8
    return_rsp: u64,      // offset 16 (saved kernel rsp for enter_userspace return on TaskExit)
    return_rip: u64,      // offset 24
    exit_code: i64,       // offset 32
}

#[repr(align(16))]
struct SyscallStack([u8; 32768]);

const MAX_RING3_DEPTH: usize = 4;
static mut SYSCALL_STACKS: [SyscallStack; MAX_RING3_DEPTH] = [
    SyscallStack([0; 32768]),
    SyscallStack([0; 32768]),
    SyscallStack([0; 32768]),
    SyscallStack([0; 32768]),
];
static mut RING3_DEPTH: usize = 0;
static mut PER_CPU: PerCpuSyscallState = PerCpuSyscallState {
    kernel_rsp: 0,
    saved_user_rsp: 0,
    return_rsp: 0,
    return_rip: 0,
    exit_code: 0,
};

static SYSCALL_HANDLER: AtomicU64 = AtomicU64::new(0);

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

    // Preserve user return frame + ALL user GPRs (never leak kernel register values to Ring 3!)
    push qword ptr gs:[8]   // user RSP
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

    // Restore x87/SSE/AVX/AVX-512 state with runtime guard
    mov r12, rax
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
    swapgs
    sysretq

.global dinoforge_enter_ring3
dinoforge_enter_ring3:
    // rdi = user_rip, rsi = user_rsp, rdx = &mut PER_CPU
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
    iretq

.global dinoforge_ring3_return
dinoforge_ring3_return:
    // Returned here cleanly from TaskExit syscall (rax = exit_code)
    sti
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.global dinoforge_exit_ring3_to_kernel
dinoforge_exit_ring3_to_kernel:
    // rdi = exit_code
    mov rax, rdi
    mov rsp, gs:[16]
    mov rcx, gs:[24]
    swapgs
    jmp rcx
"#
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn dinoforge_syscall_entry();
    fn dinoforge_enter_ring3(user_rip: u64, user_rsp: u64, per_cpu: *mut PerCpuSyscallState) -> isize;
    fn dinoforge_exit_ring3_to_kernel(exit_code: isize) -> !;
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_rust_syscall_trampoline(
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
        return -38; // ENOSYS
    }
    let handler: SyscallHandlerFn = unsafe { core::mem::transmute(f_addr as usize) };
    handler(nr, a0, a1, a2, a3, a4, a5)
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn rdmsr(_msr: u32) -> u64 {
    0
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn wrmsr(_msr: u32, _val: u64) {}

pub fn init(handler: SyscallHandlerFn) {
    SYSCALL_HANDLER.store(handler as usize as u64, Ordering::Release);
    unsafe {
        let kstack_top = (&raw const SYSCALL_STACKS[0].0 as *const u8 as u64) + 32768;
        PER_CPU.kernel_rsp = kstack_top & !15;
        gdt::set_kernel_rsp0(PER_CPU.kernel_rsp);

        wrmsr(IA32_KERNEL_GS_BASE_MSR, (&raw const PER_CPU) as u64);

        // Enable SCE (bit 0) in IA32_EFER
        let efer = rdmsr(IA32_EFER_MSR);
        wrmsr(IA32_EFER_MSR, efer | 1);

        // IA32_STAR:
        //   bits 47:32 = kernel CS (0x08; SS = 0x08 + 8 = 0x10)
        //   bits 63:48 = user base (0x10; SYSRET loads SS = 0x10+8|3 = 0x1B, CS = 0x10+16|3 = 0x23)
        let star: u64 = ((0x10u64) << 48) | ((gdt::KERNEL_CS as u64) << 32);
        wrmsr(IA32_STAR_MSR, star);
        #[cfg(target_arch = "x86_64")]
        wrmsr(IA32_LSTAR_MSR, dinoforge_syscall_entry as *const () as u64);
        #[cfg(not(target_arch = "x86_64"))]
        let _ = IA32_LSTAR_MSR;
        wrmsr(IA32_FMASK_MSR, 0x200); // Mask IF on SYSCALL entry
    }
}

/// Drops into Ring 3 (`CPL=3`) at `user_rip` with `user_rsp` and returns cleanly when Ring 3 calls
/// `exit_ring3_to_kernel(code)`. Supports nested `ProcSpawn` up to `MAX_RING3_DEPTH` levels!
pub unsafe fn enter_ring3(user_rip: u64, user_rsp: u64) -> isize {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let depth = RING3_DEPTH;
        if depth >= MAX_RING3_DEPTH {
            return -12; // ENOMEM
        }
        let saved_kernel_rsp = PER_CPU.kernel_rsp;
        let saved_user_rsp = PER_CPU.saved_user_rsp;
        let saved_return_rsp = PER_CPU.return_rsp;
        let saved_return_rip = PER_CPU.return_rip;

        let next_kstack = ((&raw const SYSCALL_STACKS[depth].0 as *const u8 as u64) + 32768) & !15;
        PER_CPU.kernel_rsp = next_kstack;
        gdt::set_kernel_rsp0(next_kstack);
        RING3_DEPTH = depth + 1;

        // If called nested from inside a SYSCALL (depth > 0), GS_BASE is currently kernel &PER_CPU;
        // swapgs so the child runs in Ring 3 with KERNEL_GS_BASE == &PER_CPU.
        if depth > 0 {
            asm!("swapgs", options(nomem, nostack, preserves_flags));
        }

        let code = dinoforge_enter_ring3(user_rip, user_rsp, &raw mut PER_CPU);

        // Restore GS_BASE == &PER_CPU if returning into an active parent SYSCALL handler.
        if depth > 0 {
            asm!("swapgs", options(nomem, nostack, preserves_flags));
        }

        RING3_DEPTH = depth;
        PER_CPU.kernel_rsp = saved_kernel_rsp;
        PER_CPU.saved_user_rsp = saved_user_rsp;
        PER_CPU.return_rsp = saved_return_rsp;
        PER_CPU.return_rip = saved_return_rip;
        gdt::set_kernel_rsp0(saved_kernel_rsp);
        code
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (user_rip, user_rsp, unsafe { RING3_DEPTH });
        -14
    }
}

/// Called from `SyscallNr::TaskExit` to exit the current Ring-3 task cleanly back to kernel boot.
pub fn exit_ring3_to_kernel(exit_code: isize) -> ! {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        dinoforge_exit_ring3_to_kernel(exit_code)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = exit_code;
        loop {
            core::hint::spin_loop();
        }
    }
}
