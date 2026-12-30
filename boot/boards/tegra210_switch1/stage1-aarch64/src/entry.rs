//! Bare-metal AArch64 ARM64 Linux Image header (`0x00..0x40`), resident EL3 PSCI 1.0 monitor
//! installation (`0x8000_0000`), Secure EL3 GICv2 Group-1 setup, and EL3 -> EL2 -> EL1 `_start`.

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
    "    mov x19, x0",                     // Preserve fdt_ptr across EL transitions
    "    mrs x0, CurrentEL",
    "    and x0, x0, #0xC",
    "    cmp x0, #0xC",
    "    b.eq .L_from_el3",
    "    cmp x0, #0x8",
    "    b.eq .L_el2_entry",
    "    b .L_el1_entry",

    // --- Secure EL3 bringup: install resident PSCI 1.0 monitor, SYSCTR0, and GICv2 Group 1 NS ---
    ".L_from_el3:",
    // Coming out of BPMP CCPLEX reset at EL3, x0 does NOT hold a valid FDT pointer!
    "    mov x19, xzr",
    // Only install Tegra 0x8000_0000 monitor, SYSCTR0 & GICv2 when executing in Tegra DRAM (0x8xxx_xxxx)
    "    adr x0, _start",
    "    lsr x0, x0, #28",
    "    cmp x0, #8",
    "    b.ne .L_el3_common",

    // 1. Copy resident EL3 vector table + PSCI handler + secondary trampoline to 0x8000_0000
    "    adrp x1, __el3_monitor_start",
    "    add x1, x1, :lo12:__el3_monitor_start",
    "    adrp x2, __el3_monitor_end",
    "    add x2, x2, :lo12:__el3_monitor_end",
    "    movz x3, #0x0000",
    "    movk x3, #0x8000, lsl #16",
    "    mov x4, x3",
    ".L_mon_copy:",
    "    cmp x1, x2",
    "    b.hs .L_mon_copy_done",
    "    ldr x5, [x1], #8",
    "    str x5, [x4], #8",
    "    b .L_mon_copy",
    ".L_mon_copy_done:",

    // 2. Initialize resident per-core PSCI mailbox at 0x8000_E000 (Core 0=ON, Cores 1..3=OFF)
    "    movz x5, #0xE000",
    "    movk x5, #0x8000, lsl #16",
    "    stp xzr, xzr, [x5, #0]",
    "    stp xzr, xzr, [x5, #16]",         // Core 0: state = 0 (ON)
    "    mov x6, #1",
    "    stp xzr, xzr, [x5, #32]",
    "    stp x6, xzr, [x5, #48]",          // Core 1: state = 1 (OFF)
    "    stp xzr, xzr, [x5, #64]",
    "    stp x6, xzr, [x5, #80]",          // Core 2: state = 1 (OFF)
    "    stp xzr, xzr, [x5, #96]",
    "    stp x6, xzr, [x5, #112]",         // Core 3: state = 1 (OFF)
    // Zero 4-core bakery lock at 0x8000_E080..0x8000_E0A0
    "    stp xzr, xzr, [x5, #128]",
    "    stp xzr, xzr, [x5, #144]",

    // 3. Clean D-cache (dc cvau for monitor code, dc cvac for mailbox+lock) + invalidate I-cache
    "    mov x1, x3",
    ".L_mon_flush:",
    "    cmp x1, x4",
    "    b.hs .L_mon_flush_done",
    "    dc cvau, x1",
    "    add x1, x1, #64",
    "    b .L_mon_flush",
    ".L_mon_flush_done:",
    "    dc cvac, x5",
    "    add x6, x5, #64",
    "    dc cvac, x6",
    "    add x6, x5, #128",
    "    dc cvac, x6",
    "    dsb sy",
    "    ic iallu",
    "    dsb sy",
    "    isb",

    // 4. Enable Tegra210 SYSCTR0 (0x700F_0000) so CNTVCT_EL0/CNTPCT_EL0 tick at 19.2 MHz!
    "    movz x0, #0x0000",
    "    movk x0, #0x700F, lsl #16",
    "    movz w1, #0xF800",
    "    movk w1, #0x0124, lsl #16",
    "    str w1, [x0, #0x20]",             // SYSCTR0_CNTFID0 = 19,200,000 Hz
    "    mov w1, #0x3",
    "    str w1, [x0, #0x00]",             // SYSCTR0_CNTCR = EN(1) | HDBG(2)
    "    dsb sy",

    // 5. Install VBAR_EL3 = 0x8000_0000 and SP_EL3 = 0x8000_FF00
    "    msr vbar_el3, x3",
    "    msr spsel, #1",
    "    movz x1, #0xFF00",
    "    movk x1, #0x8000, lsl #16",
    "    mov sp, x1",

    // 5. Initialize Tegra210 GICv2 while STILL in Secure EL3 (SCR_EL3.NS = 0) so GICD_IGROUPR writes stick!
    "    msr scr_el3, xzr",
    "    isb",
    "    movz x0, #0x1000",
    "    movk x0, #0x5004, lsl #16",       // GICD_BASE = 0x5004_1000
    "    str wzr, [x0, #0x000]",           // GICD_CTLR = 0
    "    ldr w1, [x0, #0x004]",            // GICD_TYPER
    "    and w1, w1, #0x1F",
    "    add w1, w1, #1",
    "    cmp w1, #16",
    "    b.ls .L_gic_lines_ok",
    "    mov w1, #16",
    ".L_gic_lines_ok:",
    "    mvn w2, wzr",                     // 0xFFFF_FFFF (all IRQs -> Group 1 Non-Secure)
    "    mov w3, #0",
    ".L_gic_igrp_loop:",
    "    add x4, x0, #0x080",              // GICD_IGROUPR0 (includes PPI 27 CNTV & PPI 30 CNTP)
    "    str w2, [x4, x3, lsl #2]",
    "    cbz w3, .L_gic_igrp_next",
    "    add x4, x0, #0x180",              // GICD_ICENABLERn
    "    str w2, [x4, x3, lsl #2]",
    ".L_gic_igrp_next:",
    "    add w3, w3, #1",
    "    cmp w3, w1",
    "    b.lo .L_gic_igrp_loop",

    // Set default priorities (0xA0) for all PPIs/SPIs and route SPIs to CPU0
    "    lsl w5, w1, #3",
    "    movz w2, #0xA0A0",
    "    movk w2, #0xA0A0, lsl #16",
    "    movz w6, #0x0101",
    "    movk w6, #0x0101, lsl #16",
    "    mov w3, #0",
    ".L_gic_prio_loop:",
    "    add x4, x0, #0x400",              // GICD_IPRIORITYR0
    "    str w2, [x4, x3, lsl #2]",
    "    cmp w3, #8",
    "    b.lo .L_gic_prio_next",
    "    add x4, x0, #0x800",              // GICD_ITARGETSR0
    "    str w6, [x4, x3, lsl #2]",
    ".L_gic_prio_next:",
    "    add w3, w3, #1",
    "    cmp w3, w5",
    "    b.lo .L_gic_prio_loop",

    "    mov w2, #0x3",
    "    str w2, [x0, #0x000]",            // GICD_CTLR = EnableGrp0 | EnableGrp1

    "    movz x0, #0x2000",
    "    movk x0, #0x5004, lsl #16",       // GICC_BASE = 0x5004_2000
    "    mov w2, #0xFF",
    "    str w2, [x0, #0x004]",            // GICC_PMR = 0xFF
    "    str wzr, [x0, #0x008]",           // GICC_BPR = 0x0
    "    mov w2, #0x3",
    "    str w2, [x0, #0x000]",            // GICC_CTLR = EnableGrp0 | EnableGrp1 (FIQEn=0)
    "    dsb sy",

    // 6. Program CNTFRQ_EL0, SCR_EL3, CPTR_EL3, MDCR_EL3 and drop EL3 -> EL2h
    ".L_el3_common:",
    "    movz x1, #0xF800",                // 19,200,000 Hz = 0x0124_F800 (Tegra210 OSC)
    "    movk x1, #0x0124, lsl #16",
    "    msr cntfrq_el0, x1",
    "    mov x1, #0x501",                  // SCR_EL3: RW=1, HCE=1, NS=1, SMD=0, IRQ=0, FIQ=0
    "    msr scr_el3, x1",
    "    msr cptr_el3, xzr",               // Do not trap FP/SIMD to EL3
    "    msr mdcr_el3, xzr",               // Do not trap debug/PMU to EL3
    "    msr sctlr_el2, xzr",              // Clean EL2 control state (MMU/caches off)
    "    mov x1, #0x3C9",                  // SPSR_EL3: EL2h + DAIF masked
    "    msr spsr_el3, x1",
    "    adr x1, .L_el2_entry",
    "    msr elr_el3, x1",
    "    isb",
    "    eret",

    // --- EL2 -> EL1h drop ---
    ".L_el2_entry:",
    "    mov x1, #(1 << 31)",              // HCR_EL2: RW=1 (AArch64 EL1), IMO=0, FMO=0
    "    msr hcr_el2, x1",
    "    mov x1, #3",                      // CNTHCTL_EL2: EL1PCTEN | EL1PCEN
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
