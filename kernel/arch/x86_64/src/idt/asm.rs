//! x86_64 Interrupt Descriptor Table (IDT) structures and assembly ISR/IRQ trampolines.

#[cfg(target_arch = "x86_64")]
use crate::gdt;
#[cfg(target_arch = "x86_64")]
use core::arch::{asm, global_asm};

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
    mov rsi, rsp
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

    mov rax, cr0
    mov [rsp + 2696], rax
    test al, 8
    jnz 12f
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

    test byte ptr [rsp + 2696], 8
    jnz 15f
    mov rax, cr0
    mov [rsp + 2704], rax
    test al, 8
    jz 16f
    clts
16:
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
    test byte ptr [rsp + 2696], 8
    jnz 17f
    test byte ptr [rsp + 2704], 8
    jz 17f
    mov rax, [rsp + 2704]
    mov cr0, rax
17:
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

    mov rax, cr0
    mov [rsp + 2696], rax
    test al, 8
    jnz 22f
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

    test byte ptr [rsp + 2696], 8
    jnz 25f
    mov rax, cr0
    mov [rsp + 2704], rax
    test al, 8
    jz 26f
    clts
26:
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
    test byte ptr [rsp + 2696], 8
    jnz 27f
    test byte ptr [rsp + 2704], 8
    jz 27f
    mov rax, [rsp + 2704]
    mov cr0, rax
27:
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

pub(super) fn populate_idt_gates() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        for vec in 0..32usize {
            let ist = if vec == super::EXCEPTION_DF as usize { 1 } else { 0 };
            IDT[vec] = IdtEntry::interrupt_gate(isr_exc_table[vec], ist);
        }

        IDT[super::VECTOR_TIMER as usize] =
            IdtEntry::interrupt_gate(isr_timer_stub as *const () as u64, 0);

        let irq_base = isr_irq_stubs_start as *const () as u64;
        for vec in 0x21u8..=0xFEu8 {
            let stub_addr = irq_base + ((vec - 0x21) as u64) * 16;
            IDT[vec as usize] = IdtEntry::interrupt_gate(stub_addr, 0);
        }

        IDT[super::VECTOR_SPURIOUS as usize] =
            IdtEntry::interrupt_gate(isr_spurious_stub as *const () as u64, 0);
    }
}
