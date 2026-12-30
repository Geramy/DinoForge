//! Position-independent resident AArch64 EL3 PSCI 1.0 SMC monitor + secondary core trampoline.
//!
//! Copied by `entry.rs` to physical `0x8000_0000` (2 KiB-aligned `VBAR_EL3`) before Core 0
//! drops from Secure EL3 to EL2/EL1h. Survives for the lifetime of the kernel because
//! `Tegra210Board::memory_map_snapshot` reserves `0x8000_0000..0x8008_0000`.
//!
//! Layout inside `0x8000_0000..0x8001_0000` (64 KiB):
//! - `0x8000_0000..0x8000_0800`: 2 KiB-aligned EL3 vector table (16 × 128 B slots)
//! - `0x8000_0800..0x8000_4000`: PSCI 1.0 SMC handler + secondary EL3 entry trampoline
//! - `0x8000_E000..0x8000_E080`: Per-core mailbox (`4 × 32 B`: `[entry, ctx, state, rsv]`)
//! - `0x8000_E080..0x8000_E0A0`: 4-core Lamport bakery lock (`choosing[4]`, `number[4]`)
//! - `0x8000_F000..0x8000_FF00`: Per-core `SP_EL3` stacks (`0x8000_FF00 - core * 0x400`)

use core::arch::global_asm;

global_asm!(
    ".section .text.el3_monitor, \"ax\"",
    ".balign 2048",
    ".global _el3_monitor_vectors",
    "_el3_monitor_vectors:",
    // 0x000..0x3FF: Current EL SP0 & SPx (safe halt fallbacks)
    "1:  wfi; b 1b", ".balign 128",
    "2:  wfi; b 2b", ".balign 128",
    "3:  wfi; b 3b", ".balign 128",
    "4:  wfi; b 4b", ".balign 128",
    "5:  wfi; b 5b", ".balign 128",
    "6:  wfi; b 6b", ".balign 128",
    "7:  wfi; b 7b", ".balign 128",
    "8:  wfi; b 8b", ".balign 128",
    // 0x400: Lower EL AArch64 Sync (SMC64/SMC32) + IRQ/FIQ/SError
    "    b .L_el3_sync_lower", ".balign 128",
    "    eret", ".balign 128",
    "    eret", ".balign 128",
    "    eret", ".balign 128",
    // 0x600: Lower EL AArch32 Sync + IRQ/FIQ/SError
    "    b .L_el3_sync_lower", ".balign 128",
    "    eret", ".balign 128",
    "    eret", ".balign 128",
    "    eret", ".balign 128",

    // --- Synchronous exception handler from Lower EL (+0x800) ---
    ".L_el3_sync_lower:",
    "    stp x1, x2, [sp, #-96]!",
    "    stp x3, x4, [sp, #16]",
    "    stp x5, x6, [sp, #32]",
    "    stp x7, x8, [sp, #48]",
    "    stp x9, x10, [sp, #64]",
    "    stp x11, x12, [sp, #80]",

    "    mrs x4, esr_el3",
    "    lsr x4, x4, #26",
    "    cmp x4, #0x17",
    "    b.eq .L_psci_dispatch",
    "    cmp x4, #0x13",
    "    b.eq .L_psci_dispatch",
    // Non-SMC sync trap: advance ELR_EL3 += 4 and return -1
    "    mrs x4, elr_el3",
    "    add x4, x4, #4",
    "    msr elr_el3, x4",
    "    mov x0, #-1",
    "    b .L_el3_eret",

    // --- PSCI 1.0 SMC dispatcher (x0=fid, x1=arg1, x2=arg2, x3=arg3) ---
    ".L_psci_dispatch:",
    // PSCI_VERSION (0x8400_0000) -> 0x0001_0000 (v1.0)
    "    movz w4, #0x0000; movk w4, #0x8400, lsl #16",
    "    cmp w0, w4; b.ne .L_chk_features",
    "    movz x0, #0x0001, lsl #16; b .L_el3_eret",

    // PSCI_FEATURES (0x8400_000A)
    ".L_chk_features:",
    "    movz w4, #0x000A; movk w4, #0x8400, lsl #16",
    "    cmp w0, w4; b.ne .L_chk_cpu_on",
    "    movz w4, #0x0000; movk w4, #0x8400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    movz w4, #0x0002; movk w4, #0x8400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    movz w4, #0x0003; movk w4, #0xC400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    movz w4, #0x0004; movk w4, #0xC400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    movz w4, #0x0008; movk w4, #0x8400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    movz w4, #0x0009; movk w4, #0x8400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    movz w4, #0x000A; movk w4, #0x8400, lsl #16; cmp w1, w4; b.eq .L_psci_ok",
    "    b .L_psci_not_supported",

    // PSCI_CPU_ON_64 (0xC400_0003): x1=mpidr, x2=entry_phys, x3=context_id
    ".L_chk_cpu_on:",
    "    movz w4, #0x0003; movk w4, #0xC400, lsl #16",
    "    cmp w0, w4; b.ne .L_chk_cpu_off",
    "    lsr x5, x1, #8; cbnz x5, .L_psci_invalid",
    "    and x4, x1, #0xFF; cmp x4, #4; b.hs .L_psci_invalid",
    "    cbz x2, .L_psci_invalid",
    "    tst x2, #3; b.ne .L_psci_invalid",

    // Serialize mailbox + SB_AA64_RESET + PMC/CAR/FLOW via MMU-off-safe bakery lock at 0x8000_E080
    "    mrs x12, mpidr_el1; and x12, x12, #3",
    "    movz x11, #0xE080; movk x11, #0x8000, lsl #16",
    "    mov w6, #1; str w6, [x11, x12, lsl #2]; dsb sy",
    "    add x7, x11, #16",
    "    ldr w6, [x7, #0]; ldr w8, [x7, #4]; cmp w6, w8; csel w6, w6, w8, hs",
    "    ldr w8, [x7, #8]; cmp w6, w8; csel w6, w6, w8, hs",
    "    ldr w8, [x7, #12]; cmp w6, w8; csel w6, w6, w8, hs",
    "    add w6, w6, #1",
    "    str w6, [x7, x12, lsl #2]; dsb sy",
    "    str wzr, [x11, x12, lsl #2]; dsb sy",
    "    mov x8, #0",
    ".L_bakery_loop:",
    "    cmp x8, x12; b.eq .L_bakery_next",
    ".L_bakery_wait_ch:",
    "    ldr w9, [x11, x8, lsl #2]; cbnz w9, .L_bakery_wait_ch",
    ".L_bakery_wait_num:",
    "    ldr w9, [x7, x8, lsl #2]; cbz w9, .L_bakery_next",
    "    cmp w9, w6; b.lo .L_bakery_wait_num",
    "    b.hi .L_bakery_next",
    "    cmp x8, x12; b.lo .L_bakery_wait_num",
    ".L_bakery_next:",
    "    add x8, x8, #1; cmp x8, #4; b.lo .L_bakery_loop",
    "    dsb sy",

    // Check per-core mailbox at 0x8000_E000 + core * 32 (Core 0 is ON -> ALREADY_ON)
    "    movz x5, #0xE000; movk x5, #0x8000, lsl #16",
    "    add x5, x5, x4, lsl #5",
    "    ldr x6, [x5, #16]",
    "    cmp x6, #1",
    "    b.ne .L_cpu_on_unlock_already",
    "    cbz x4, .L_cpu_on_unlock_invalid",

    // Write (entry_phys, context_id, state=0 ON), clean PoC + DSB BEFORE releasing reset
    "    str x2, [x5, #0]",
    "    str x3, [x5, #8]",
    "    str xzr, [x5, #16]",
    "    dc cvac, x5",
    "    dsb sy",

    // Program Tegra210 SB_AA64_RESET_{LOW,HIGH} (0x6000_C230/0x6000_C234)
    "    adr x6, _el3_secondary_entry",
    "    movz x7, #0xC200; movk x7, #0x6000, lsl #16",
    "    orr w8, w6, #1; str w8, [x7, #0x30]",
    "    lsr x8, x6, #32; str w8, [x7, #0x34]",
    "    dsb sy",

    // Power-ungate PMC_PARTID_CE{1,2,3} (partid = core + 8 = 9, 10, 11)
    "    movz x7, #0xE400; movk x7, #0x7000, lsl #16",
    "    add w8, w4, #8; mov w9, #1; lsl w9, w9, w8",
    "    ldr w10, [x7, #0x38]; tst w10, w9; b.ne .L_cpu_on_ungated",
    "    orr w10, w8, #0x100; str w10, [x7, #0x30]",
    "    mov w10, #10000",
    ".L_cpu_on_pmc_wait:",
    "    ldr w8, [x7, #0x38]; tst w8, w9; b.ne .L_cpu_on_ungated",
    "    subs w10, w10, #1; b.ne .L_cpu_on_pmc_wait",
    ".L_cpu_on_ungated:",

    // Enable CPU clock + release reset in CAR (0x6000_6000)
    "    movz x7, #0x6000; movk x7, #0x6000, lsl #16",
    "    mov w8, #1; lsl w8, w8, w4",
    "    str w8, [x7, #0x460]",
    "    str w8, [x7, #0x454]",

    // Clear FLOW_CTLR_CPU{core}_CSR + HALT_CPU{core}_EVENTS (0x6000_7000)
    "    movz x7, #0x7000; movk x7, #0x6000, lsl #16",
    "    lsl x8, x4, #3",
    "    add x9, x8, #0x10; str wzr, [x7, x9]",
    "    add x9, x8, #0x0C; str wzr, [x7, x9]",
    "    dsb sy",
    // Release bakery lock and return PSCI_RET_SUCCESS
    "    add x7, x11, #16; str wzr, [x7, x12, lsl #2]; dsb sy; sev",
    "    b .L_psci_ok",
    ".L_cpu_on_unlock_already:",
    "    add x7, x11, #16; str wzr, [x7, x12, lsl #2]; dsb sy",
    "    b .L_psci_already_on",
    ".L_cpu_on_unlock_invalid:",
    "    add x7, x11, #16; str wzr, [x7, x12, lsl #2]; dsb sy",
    "    b .L_psci_invalid",

    // PSCI_CPU_OFF (0x8400_0002): mark current core OFF and halt in WFI
    ".L_chk_cpu_off:",
    "    movz w4, #0x0002; movk w4, #0x8400, lsl #16",
    "    cmp w0, w4; b.ne .L_chk_affinity_info",
    "    mrs x4, mpidr_el1; and x4, x4, #0xFF; cmp x4, #4; b.hs .L_cpu_off_halt",
    "    movz x5, #0xE000; movk x5, #0x8000, lsl #16",
    "    add x5, x5, x4, lsl #5",
    "    mov x6, #1; str x6, [x5, #16]; dc cvac, x5; dsb sy",
    ".L_cpu_off_halt:",
    "    wfi; b .L_cpu_off_halt",

    // PSCI_AFFINITY_INFO_64 (0xC400_0004): x1=target_affinity, x2=lowest_level (must be 0)
    ".L_chk_affinity_info:",
    "    movz w4, #0x0004; movk w4, #0xC400, lsl #16",
    "    cmp w0, w4; b.ne .L_chk_system_off",
    "    cbnz x2, .L_psci_invalid",
    "    lsr x5, x1, #8; cbnz x5, .L_psci_invalid",
    "    and x4, x1, #0xFF; cmp x4, #4; b.hs .L_psci_invalid",
    "    movz x5, #0xE000; movk x5, #0x8000, lsl #16",
    "    add x5, x5, x4, lsl #5",
    "    ldr x0, [x5, #16]; b .L_el3_eret",

    // PSCI_SYSTEM_OFF (0x8400_0008): write PMC power-off (0x7000_E400) and halt
    ".L_chk_system_off:",
    "    movz w4, #0x0008; movk w4, #0x8400, lsl #16",
    "    cmp w0, w4; b.ne .L_chk_system_reset",
    "    movz x7, #0xE400; movk x7, #0x7000, lsl #16",
    "    ldr w8, [x7, #0x00]; orr w8, w8, #0x100; str w8, [x7, #0x00]; dsb sy",
    ".L_sys_off_halt:",
    "    wfi; b .L_sys_off_halt",

    // PSCI_SYSTEM_RESET (0x8400_0009): write PMC_CNTRL |= 0x10 (MAIN_RST) and halt
    ".L_chk_system_reset:",
    "    movz w4, #0x0009; movk w4, #0x8400, lsl #16",
    "    cmp w0, w4; b.ne .L_psci_not_supported",
    "    movz x7, #0xE400; movk x7, #0x7000, lsl #16",
    "    ldr w8, [x7, #0x00]; orr w8, w8, #0x10; str w8, [x7, #0x00]; dsb sy",
    ".L_sys_rst_halt:",
    "    wfi; b .L_sys_rst_halt",

    ".L_psci_ok:",
    "    mov x0, #0; b .L_el3_eret",
    ".L_psci_not_supported:",
    "    mov x0, #-1; b .L_el3_eret",
    ".L_psci_invalid:",
    "    mov x0, #-2; b .L_el3_eret",
    ".L_psci_already_on:",
    "    mov x0, #-4",

    ".L_el3_eret:",
    "    ldp x11, x12, [sp, #80]",
    "    ldp x9, x10, [sp, #64]",
    "    ldp x7, x8, [sp, #48]",
    "    ldp x5, x6, [sp, #32]",
    "    ldp x3, x4, [sp, #16]",
    "    ldp x1, x2, [sp], #96",
    "    eret",

    // --- Secondary Cortex-A57 EL3 entry trampoline (cores 1..=3) ---
    ".balign 16",
    ".global _el3_secondary_entry",
    "_el3_secondary_entry:",
    "    msr daifset, #0xf",
    "    mrs x19, mpidr_el1; and x19, x19, #0xFF",
    "    cmp x19, #4; b.hs .L_sec_halt",

    // Install VBAR_EL3 = 0x8000_0000 and per-core SP_EL3 = 0x8000_FF00 - core * 0x400
    "    movz x0, #0x0000; movk x0, #0x8000, lsl #16; msr vbar_el3, x0",
    "    msr spsel, #1",
    "    movz x1, #0xFF00; movk x1, #0x8000, lsl #16",
    "    sub x1, x1, x19, lsl #10; mov sp, x1",

    // Program CNTFRQ_EL0 = 19,200,000 Hz (0x0124_F800)
    "    movz x0, #0xF800; movk x0, #0x0124, lsl #16; msr cntfrq_el0, x0",

    // Keep SCR_EL3.NS = 0 (Secure EL3) while initializing banked GICv2 Group 1!
    "    msr scr_el3, xzr; isb",
    "    movz x0, #0x1000; movk x0, #0x5004, lsl #16",
    "    mvn w1, wzr; str w1, [x0, #0x80]",
    "    movz w2, #0xA0A0; movk w2, #0xA0A0, lsl #16",
    "    add x3, x0, #0x400; mov w4, #8",
    ".L_sec_gic_prio:",
    "    str w2, [x3], #4; subs w4, w4, #1; b.ne .L_sec_gic_prio",
    "    movz x0, #0x2000; movk x0, #0x5004, lsl #16",
    "    mov w1, #0xFF; str w1, [x0, #0x04]",
    "    str wzr, [x0, #0x08]",
    "    mov w1, #0x3; str w1, [x0, #0x00]; dsb sy",

    // Configure EL3/EL2/EL1 control registers for Non-Secure EL1h AP entry
    "    mov x0, #0x501; msr scr_el3, x0",
    "    msr cptr_el3, xzr; msr mdcr_el3, xzr; isb",
    "    mov x0, #(1 << 31); msr hcr_el2, x0",
    "    mov x0, #3; msr cnthctl_el2, x0",
    "    msr cntvoff_el2, xzr; msr cptr_el2, xzr; msr sctlr_el2, xzr",
    "    movz x0, #0x0800; movk x0, #0x30D0, lsl #16; msr sctlr_el1, x0",
    "    mov x0, #(3 << 20); msr cpacr_el1, x0",

    // Load (entry_phys, context_id) from resident mailbox 0x8000_E000 + core * 32
    "    movz x5, #0xE000; movk x5, #0x8000, lsl #16",
    "    add x5, x5, x19, lsl #5",
    "    ldr x20, [x5, #0]; ldr x21, [x5, #8]",
    "    cbz x20, .L_sec_halt",

    // ERET directly to EL1h dinoforge_aarch64_ap_entry(x0 = context_id)
    "    msr elr_el3, x20",
    "    mov x0, #0x3C5; msr spsr_el3, x0",
    "    mov x0, x21; isb; eret",
    ".L_sec_halt:",
    "    wfi; b .L_sec_halt",
);
