//! Bare-metal AArch64 ARM64 Linux Image header (`0x00..0x40`) and EL3 -> EL2 -> EL1 `_start`.

use core::arch::global_asm;

global_asm!(
    // 64-byte ARM64 Linux Image header at offset 0x00 (0x8008_0000).
    ".section .text.header, \"ax\"",
    ".global _header",
    "_header:",
    "    .word 0x14000010",                // 0x00: b +0x40 -> _start at 0x8008_0040
    "    .word 0",                         // 0x04: code1
    "    .quad 0x00080000",                // 0x08: text_offset (512 KiB)
    "    .quad _image_size",               // 0x10: image_size (_image_end - _image_start)
    "    .quad 0x0A",                      // 0x18: flags (LE, 4K pages, anywhere)
    "    .quad 0",                         // 0x20: res2
    "    .quad 0",                         // 0x28: res3
    "    .quad 0",                         // 0x30: res4
    "    .word 0x644D5241",                // 0x38: magic (\"ARM\\x64\")
    "    .word 0",                         // 0x3C: res5
    // Real AArch64 entry at offset 0x40 (0x8008_0040).
    ".section .text.entry, \"ax\"",
    ".global _start",
    "_start:",
    "    msr daifset, #0xf",
    "    mov x19, x0",                     // Preserve QEMU FDT pointer across EL transitions
    "    mrs x0, CurrentEL",
    "    and x0, x0, #0xC",
    "    cmp x0, #0xC",
    "    b.eq .L_from_el3",
    "    cmp x0, #0x8",
    "    b.eq .L_el2_entry",
    "    b .L_el1_entry",
    // --- EL3 -> EL2h drop (Cortex-A57 reset vector after BPMP release) ---
    ".L_from_el3:",
    "    mov x19, xzr",                   // BPMP reset vector does not supply a valid FDT in x0
    "    adrp x1, __el3_vectors",
    "    add x1, x1, :lo12:__el3_vectors",
    "    msr vbar_el3, x1",              // Keep a resident SMC endpoint after entering EL1
    "    adrp x1, __el3_stacks",
    "    add x1, x1, :lo12:__el3_stacks",
    "    add x1, x1, #1, lsl #12",      // Core 0's 4 KiB EL3 stack top
    "    msr spsel, #1",
    "    mov sp, x1",
    "    isb",
    "    mov x0, #1",                     // Secure BSP: banked SGI/PPI and global SPI Group 1
    "    bl el3_gic_group1_init",
    "    mrs x1, cntfrq_el0",
    "    cbnz x1, .L_cntfrq_ok",
    "    movz x1, #0xF800",                // 19,200,000 Hz = 0x0124_F800 (Tegra210 OSC)
    "    movk x1, #0x0124, lsl #16",
    "    msr cntfrq_el0, x1",
    ".L_cntfrq_ok:",
    "    mov x1, #0x501",                  // SCR_EL3: RW(1<<10) | HCE(1<<8) | NS(1<<0), SMD=0
    "    msr scr_el3, x1",
    "    msr cptr_el3, xzr",               // Do not trap FP/SIMD to EL3
    "    msr sctlr_el2, xzr",              // Clean EL2 control state (MMU/caches off)
    "    mov x1, #0x3C9",                  // SPSR_EL3: EL2h + DAIF masked
    "    msr spsr_el3, x1",
    "    adr x1, .L_el2_entry",
    "    msr elr_el3, x1",
    "    isb",
    "    eret",
    // --- EL2 -> EL1h drop ---
    ".L_el2_entry:",
    "    mov x1, #(1 << 31)",              // HCR_EL2: RW=1 (AArch64 EL1), E2H=0
    "    msr hcr_el2, x1",
    "    mrs x1, cnthctl_el2",
    "    orr x1, x1, #3",                  // EL1PCTEN | EL1PCEN: allow EL1 timer/counter
    "    msr cnthctl_el2, x1",
    "    msr cntvoff_el2, xzr",
    "    msr cptr_el2, xzr",               // Do not trap FP/SIMD to EL2
    "    movz x1, #0x0800",                // SCTLR_EL1: ARMv8 RES1 reset, MMU/caches off
    "    movk x1, #0x30D0, lsl #16",
    "    msr sctlr_el1, x1",
    "    mov x1, #0x3C5",                  // SPSR_EL2: EL1h + DAIF masked
    "    msr spsr_el2, x1",
    "    adr x1, .L_el1_entry",
    "    msr elr_el2, x1",
    "    isb",
    "    eret",
    // --- EL1h runtime bring-up ---
    ".L_el1_entry:",
    "    mov x1, #(3 << 20)",              // CPACR_EL1.FPEN = 0b11 (enable FP/SIMD)
    "    msr cpacr_el1, x1",
    "    isb",
    "    adrp x1, __stack_top",
    "    add x1, x1, :lo12:__stack_top",
    "    mov sp, x1",
    // Zero .bss (__bss_start..__bss_end, 16-byte aligned in linker.ld)
    "    adrp x1, __bss_start",
    "    add x1, x1, :lo12:__bss_start",
    "    adrp x2, __bss_end",
    "    add x2, x2, :lo12:__bss_end",
    ".L_bss_zero:",
    "    cmp x1, x2",
    "    b.hs .L_bss_done",
    "    stp xzr, xzr, [x1], #16",
    "    b .L_bss_zero",
    ".L_bss_done:",
    "    mov x0, x19",                     // Pass fdt_ptr to stage1_main(fdt_ptr: u64) -> !
    "    bl stage1_main",
    ".L_unreachable_trap:",
    "    wfi",
    "    b .L_unreachable_trap",
);
