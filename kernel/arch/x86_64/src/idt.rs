#[cfg(target_arch = "x86_64")]
use crate::gdt;
use crate::{apic, paging, syscall};
#[cfg(target_arch = "x86_64")]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use kernel_hal::PageTable;

pub const VECTOR_TIMER: u8 = 0x20;
pub const VECTOR_TLB_SHOOTDOWN: u8 = 0xFD;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

pub const EXCEPTION_DE: u64 = 0;
pub const EXCEPTION_UD: u64 = 6;
pub const EXCEPTION_DF: u64 = 8;
pub const EXCEPTION_GP: u64 = 13;
pub const EXCEPTION_PF: u64 = 14;

/// POSIX `-EFAULT` exit code returned when Ring 3 faults cleanly back to the kernel.
pub const EFAULT: isize = -14;

/// Runtime XSAVE save-mode selector checked by ISR, SYSCALL, and context-switch assembly stubs.
pub const XSAVE_MODE_NONE: u32 = 0;
pub const XSAVE_MODE_FXSAVE: u32 = 1;
pub const XSAVE_MODE_XSAVE: u32 = 2;

/// 64-byte-aligned XSAVE area covering x87 + SSE + AVX + AVX-512 (opmask + ZMM_Hi256 + Hi16_ZMM).
pub const XSAVE_AREA_SIZE: usize = 2688;

#[unsafe(no_mangle)]
pub static DINOFORGE_XSAVE_MODE: AtomicU32 = AtomicU32::new(XSAVE_MODE_NONE);
#[unsafe(no_mangle)]
pub static DINOFORGE_XCR0_LO: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
pub static DINOFORGE_XCR0_HI: AtomicU32 = AtomicU32::new(0);

static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static TIMER_HOOK: AtomicU64 = AtomicU64::new(0);

static LAST_EXCEPTION: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_VECTOR: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_RIP: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_CR2: AtomicU64 = AtomicU64::new(0);
static LAST_FAULT_ERR_CODE: AtomicU64 = AtomicU64::new(0);
static USER_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static KERNEL_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);

static IRQ_HANDLERS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];

/// Diagnostic snapshot of the most recent CPU fault (Ring 3 or Ring 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultRecord {
    pub vector: u64,
    pub rip: u64,
    pub cr2: u64,
    pub err_code: u64,
}

#[repr(C)]
struct ExceptionFrame {
    vector: u64,
    err_code: u64,
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_lo: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_hi: u32,
    zero: u32,
}

#[cfg(target_arch = "x86_64")]
impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_lo: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_hi: 0,
            zero: 0,
        }
    }

    fn interrupt_gate(handler: u64, ist: u8) -> Self {
        Self {
            offset_lo: (handler & 0xFFFF) as u16,
            selector: gdt::KERNEL_CS,
            ist: ist & 0x7,
            type_attr: 0x8E, // Present, DPL=0, 64-bit interrupt gate
            offset_mid: ((handler >> 16) & 0xFFFF) as u16,
            offset_hi: ((handler >> 32) & 0xFFFF_FFFF) as u32,
            zero: 0,
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
struct IdtPtr {
    limit: u16,
    base: u64,
}

#[cfg(target_arch = "x86_64")]
static mut IDT: [IdtEntry; 256] = [IdtEntry::missing(); 256];

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
.macro exc_noerr vec
isr_exc_\vec:
    push 0
    push \vec
    jmp isr_exception_common
.endm

.macro exc_err vec
isr_exc_\vec:
    push \vec
    jmp isr_exception_common
.endm

exc_noerr 0
exc_noerr 1
exc_noerr 2
exc_noerr 3
exc_noerr 4
exc_noerr 5
exc_noerr 6
exc_noerr 7
exc_err   8
exc_noerr 9
exc_err   10
exc_err   11
exc_err   12
exc_err   13
exc_err   14
exc_noerr 15
exc_noerr 16
exc_err   17
exc_noerr 18
exc_noerr 19
exc_noerr 20
exc_err   21
exc_noerr 22
exc_noerr 23
exc_noerr 24
exc_noerr 25
exc_noerr 26
exc_noerr 27
exc_noerr 28
exc_err   29
exc_err   30
exc_noerr 31

.section .rodata
.balign 8
.global isr_exc_table
isr_exc_table:
    .quad isr_exc_0,  isr_exc_1,  isr_exc_2,  isr_exc_3
    .quad isr_exc_4,  isr_exc_5,  isr_exc_6,  isr_exc_7
    .quad isr_exc_8,  isr_exc_9,  isr_exc_10, isr_exc_11
    .quad isr_exc_12, isr_exc_13, isr_exc_14, isr_exc_15
    .quad isr_exc_16, isr_exc_17, isr_exc_18, isr_exc_19
    .quad isr_exc_20, isr_exc_21, isr_exc_22, isr_exc_23
    .quad isr_exc_24, isr_exc_25, isr_exc_26, isr_exc_27
    .quad isr_exc_28, isr_exc_29, isr_exc_30, isr_exc_31

.section .text
isr_exception_common:
    // Swap GS if faulting from Ring 3 ((cs & 3) == 3) so kernel GS_BASE (&PER_CPU) is active
    test qword ptr [rsp + 24], 3
    jz 1f
    swapgs
1:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    // Stack has 5 CPU qwords + err_code + vector + 9 regs = 16 qwords (128B -> 16B aligned)
    lea rdi, [rsp + 72]
    call dinoforge_exception_dispatch
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    test qword ptr [rsp + 24], 3
    jz 2f
    swapgs
2:
    add rsp, 16
    iretq

.global isr_timer_stub
isr_timer_stub:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    // Allocate 2688B 64-byte-aligned XSAVE/FXSAVE area + saved RSP at [rsp + 2688]
    mov rax, rsp
    sub rsp, 2752
    and rsp, -64
    mov [rsp + 2688], rax

    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 10f
    cmp eax, 1
    je 11f
    jmp 12f
10:
    xor eax, eax
    mov [rsp + 512], rax
    mov [rsp + 520], rax
    mov [rsp + 528], rax
    mov [rsp + 536], rax
    mov [rsp + 544], rax
    mov [rsp + 552], rax
    mov [rsp + 560], rax
    mov [rsp + 568], rax
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xsave64 [rsp]
    jmp 12f
11:
    fxsave64 [rsp]
12:
    call dinoforge_timer_isr

    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 13f
    cmp eax, 1
    je 14f
    jmp 15f
13:
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xrstor64 [rsp]
    jmp 15f
14:
    fxrstor64 [rsp]
15:
    mov rsp, [rsp + 2688]
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    iretq

.balign 16
.global isr_irq_stubs_start
isr_irq_stubs_start:
.set _df_irq_vec, 0x21
.rept 222
    push _df_irq_vec
    jmp isr_irq_common
    .balign 16
    .set _df_irq_vec, _df_irq_vec + 1
.endr

isr_irq_common:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11

    mov rax, rsp
    sub rsp, 2752
    and rsp, -64
    mov [rsp + 2688], rax

    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 20f
    cmp eax, 1
    je 21f
    jmp 22f
20:
    xor eax, eax
    mov [rsp + 512], rax
    mov [rsp + 520], rax
    mov [rsp + 528], rax
    mov [rsp + 536], rax
    mov [rsp + 544], rax
    mov [rsp + 552], rax
    mov [rsp + 560], rax
    mov [rsp + 568], rax
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xsave64 [rsp]
    jmp 22f
21:
    fxsave64 [rsp]
22:
    mov rdi, [rsp + 2688]
    movzx edi, byte ptr [rdi + 72]
    call dinoforge_irq_dispatch

    mov eax, dword ptr [rip + DINOFORGE_XSAVE_MODE]
    cmp eax, 2
    je 23f
    cmp eax, 1
    je 24f
    jmp 25f
23:
    mov eax, dword ptr [rip + DINOFORGE_XCR0_LO]
    mov edx, dword ptr [rip + DINOFORGE_XCR0_HI]
    xrstor64 [rsp]
    jmp 25f
24:
    fxrstor64 [rsp]
25:
    mov rsp, [rsp + 2688]
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    add rsp, 8
    iretq

.global isr_spurious_stub
isr_spurious_stub:
    iretq
"#
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    static isr_exc_table: [u64; 32];
    fn isr_timer_stub();
    fn isr_irq_stubs_start();
    fn isr_spurious_stub();
}

/// Configures runtime XSAVE/FXSAVE mode and XCR0 feature bitmask used by all trap/syscall/context stubs.
pub fn configure_xsave(mode: u32, xcr0: u64) {
    DINOFORGE_XCR0_LO.store(xcr0 as u32, Ordering::Release);
    DINOFORGE_XCR0_HI.store((xcr0 >> 32) as u32, Ordering::Release);
    DINOFORGE_XSAVE_MODE.store(mode, Ordering::Release);
}

#[inline]
pub fn xsave_mode() -> u32 {
    DINOFORGE_XSAVE_MODE.load(Ordering::Acquire)
}

#[inline]
pub fn xsave_xcr0_mask() -> u64 {
    let lo = DINOFORGE_XCR0_LO.load(Ordering::Acquire) as u64;
    let hi = DINOFORGE_XCR0_HI.load(Ordering::Acquire) as u64;
    (hi << 32) | lo
}

/// Registers a device/MSI IRQ handler for vector `0x21..=0xFE` (or any vector slot `0..256`).
pub fn register_irq_handler(vector: u8, handler: fn(u8)) {
    IRQ_HANDLERS[vector as usize].store(handler as usize as u64, Ordering::Release);
}

/// Clears a previously registered IRQ handler for `vector`.
pub fn unregister_irq_handler(vector: u8) {
    IRQ_HANDLERS[vector as usize].store(0, Ordering::Release);
}

/// Registers a preemptive scheduler / tick callback invoked on every LAPIC timer interrupt.
pub fn register_timer_hook(hook: fn()) {
    TIMER_HOOK.store(hook as usize as u64, Ordering::Release);
}

/// Returns diagnostic info for the most recent CPU exception/fault.
pub fn last_fault() -> FaultRecord {
    FaultRecord {
        vector: LAST_FAULT_VECTOR.load(Ordering::Acquire),
        rip: LAST_FAULT_RIP.load(Ordering::Acquire),
        cr2: LAST_FAULT_CR2.load(Ordering::Acquire),
        err_code: LAST_FAULT_ERR_CODE.load(Ordering::Acquire),
    }
}

pub fn user_fault_count() -> u64 {
    USER_FAULT_COUNT.load(Ordering::Relaxed)
}

pub fn kernel_fault_count() -> u64 {
    KERNEL_FAULT_COUNT.load(Ordering::Relaxed)
}

fn record_fault(vector: u64, rip: u64, cr2: u64, err_code: u64) {
    LAST_EXCEPTION.store(vector, Ordering::Relaxed);
    LAST_FAULT_VECTOR.store(vector, Ordering::Relaxed);
    LAST_FAULT_RIP.store(rip, Ordering::Relaxed);
    LAST_FAULT_CR2.store(cr2, Ordering::Relaxed);
    LAST_FAULT_ERR_CODE.store(err_code, Ordering::Release);
}

/// Records a Ring-3 fault and cleanly unwinds back to the kernel with `-EFAULT` instead of hanging.
pub fn recover_user_fault(vector: u64, rip: u64, cr2: u64, err_code: u64) -> ! {
    record_fault(vector, rip, cr2, err_code);
    USER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    syscall::exit_ring3_to_kernel(EFAULT)
}

#[inline]
fn read_cr2() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let cr2: u64;
        unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
        cr2
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_exception_dispatch(frame: &ExceptionFrame) -> ! {
    let cr2 = if frame.vector == EXCEPTION_PF {
        read_cr2()
    } else {
        0
    };
    let from_ring3 = (frame.cs & 3) == 3;
    if from_ring3 {
        recover_user_fault(frame.vector, frame.rip, cr2, frame.err_code);
    }

    // Kernel-mode fault (#PF, #GP, #UD, #DE, #DF, etc.): record diagnostics and halt safely.
    record_fault(frame.vector, frame.rip, cr2, frame.err_code);
    KERNEL_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
    loop {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
        #[cfg(not(target_arch = "x86_64"))]
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_timer_isr() {
    TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
    apic::eoi();
    let hook_addr = TIMER_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

#[unsafe(no_mangle)]
extern "C" fn dinoforge_irq_dispatch(vector: u8) {
    let f_addr = IRQ_HANDLERS[vector as usize].load(Ordering::Acquire);
    if f_addr != 0 {
        let handler: fn(u8) = unsafe { core::mem::transmute(f_addr as usize) };
        handler(vector);
    }
    apic::eoi();
}

fn tlb_shootdown_ipi_handler(_vector: u8) {
    paging::X86_64PageTable::flush_all_local();
}

/// Loads the already-initialized global IDT onto the calling CPU (used by secondary APs).
pub fn load_idt() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let idtr = IdtPtr {
            limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
            base: &raw const IDT as u64,
        };
        asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}

pub fn init() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        for vec in 0..32usize {
            let ist = if vec == EXCEPTION_DF as usize { 1 } else { 0 };
            IDT[vec] = IdtEntry::interrupt_gate(isr_exc_table[vec], ist);
        }

        IDT[VECTOR_TIMER as usize] =
            IdtEntry::interrupt_gate(isr_timer_stub as *const () as u64, 0);

        let irq_base = isr_irq_stubs_start as *const () as u64;
        for vec in 0x21u8..=0xFEu8 {
            let stub_addr = irq_base + ((vec - 0x21) as u64) * 16;
            IDT[vec as usize] = IdtEntry::interrupt_gate(stub_addr, 0);
        }

        IDT[VECTOR_SPURIOUS as usize] =
            IdtEntry::interrupt_gate(isr_spurious_stub as *const () as u64, 0);
    }

    register_irq_handler(VECTOR_TLB_SHOOTDOWN, tlb_shootdown_ipi_handler);
    load_idt();
}

pub fn timer_ticks() -> u64 {
    TIMER_TICKS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU8;

    static LAST_IRQ_VEC: AtomicU8 = AtomicU8::new(0);
    static TIMER_HOOK_COUNT: AtomicU32 = AtomicU32::new(0);

    fn sample_msi_irq(vec: u8) {
        LAST_IRQ_VEC.store(vec, Ordering::SeqCst);
    }

    fn sample_timer_hook() {
        TIMER_HOOK_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn idt_irq_dispatch_timer_hook_and_xsave_config() {
        register_irq_handler(0x45, sample_msi_irq);
        dinoforge_irq_dispatch(0x45);
        assert_eq!(LAST_IRQ_VEC.load(Ordering::SeqCst), 0x45);
        unregister_irq_handler(0x45);

        let before = TIMER_HOOK_COUNT.load(Ordering::SeqCst);
        register_timer_hook(sample_timer_hook);
        dinoforge_timer_isr();
        assert_eq!(TIMER_HOOK_COUNT.load(Ordering::SeqCst), before + 1);

        configure_xsave(XSAVE_MODE_XSAVE, 0xE7); // x87 + SSE + AVX + AVX-512
        assert_eq!(xsave_mode(), XSAVE_MODE_XSAVE);
        assert_eq!(xsave_xcr0_mask(), 0xE7);
        assert_eq!(XSAVE_AREA_SIZE, 2688);
    }
}
