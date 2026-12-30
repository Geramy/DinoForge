//! ARMv4T (`ARM7TDMI`) entry header (`.text.header` @ `0x4001_0000`) and `_start` (`.text.entry` @ `0x4001_0040`).
//!
//! Layout of `0x4001_0000..0x4001_0040` matches `Switch1PayloadHeader` byte-for-byte:
//! - `0x00..0x04`: `0xEA00_000E` (`b +0x40` -> `_start`)
//! - `0x04..0x0C`: `DFSW1PL\0`
//! - `0x0C..0x10`: `version = 1`
//! - `0x10..0x14`: `flags = 0b111` (STANDALONE_RCM | HEKATE_COMPAT | STAGE1_AARCH64)
//! - `0x14..0x18`: `iram_entry = 0x4001_0000`
//! - `0x18..0x1C`: `iram_stack_top = 0x4003_F000`
//! - `0x1C..0x24`: `ccplex_entry_phys = 0x0000_0000_8008_0000`
//! - `0x24..0x34`: `stage1_offset/size = 0`, `fdt_offset/size = 0` (Stage-1 loaded from SDMMC1)
//! - `0x34..0x38`: `payload_crc32` (stamped post-link by `stamp_compiled_bpmp_payload`)
//! - `0x38..0x3C`: `total_size` (`_payload_size`, also updated by `stamp_compiled_bpmp_payload`)
//! - `0x3C..0x40`: `reserved[0] = 0`

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.header, "ax", %progbits
    .arm
    .balign 4
    .global _header
_header:
    .word 0xEA00000E                @ 0x00: ARMv4T b +0x40 -> _start
    .ascii "DFSW1PL\0"              @ 0x04: SWITCH1_PAYLOAD_MAGIC
    .word 1                         @ 0x0C: version
    .word 7                         @ 0x10: flags (RCM | HEKATE | STAGE1_AARCH64)
    .word 0x40010000                @ 0x14: iram_entry
    .word 0x4003F000                @ 0x18: iram_stack_top
    .word 0x80080000                @ 0x1C: ccplex_entry_phys (lo)
    .word 0x00000000                @ 0x20: ccplex_entry_phys (hi)
    .word 0                         @ 0x24: stage1_offset (loaded from microSD)
    .word 0                         @ 0x28: stage1_size
    .word 0                         @ 0x2C: fdt_offset
    .word 0                         @ 0x30: fdt_size
    .word 0                         @ 0x34: payload_crc32 (stamped by builder)
    .word _payload_size             @ 0x38: total_size
    .word 0                         @ 0x3C: reserved[0]

    .section .text.entry, "ax", %progbits
    .arm
    .balign 4
    .global _start
_start:
    msr cpsr_c, #0xD3               @ SVC mode, IRQ + FIQ disabled
    ldr sp, =0x4003F000             @ BPMP IRAM stack top

    @ Compute runtime payload base (address of _start minus 0x40)
    adr r0, _start
    sub r0, r0, #0x40
    ldr r1, =_payload_start
    cmp r0, r1
    beq .Lrelocated_entry

    @ Stage overlap-safe PIC copier trampoline in upper IRAM (0x4003_FF00, above stack 0x4003_F000)
    @ so relocating from an overlapping higher IRAM address (e.g. 0x4001_2000 -> 0x4001_0000)
    @ never overwrites the currently executing copy loop.
    ldr r2, =_payload_size
    add r2, r2, #3
    bic r2, r2, #3
    adr r4, .Ltramp_start
    adr r5, .Ltramp_end
    ldr r6, =0x4003FF00
    mov r7, r6
.Lstage_tramp:
    cmp r4, r5
    bhs .Lrun_tramp
    ldr r3, [r4], #4
    str r3, [r7], #4
    b .Lstage_tramp
.Lrun_tramp:
    ldr r4, =.Lrelocated_entry
    bx r6

    .balign 4
.Ltramp_start:
    @ r0 = runtime src, r1 = canonical dst (_payload_start), r2 = word-aligned len, r4 = resume pc
    cmp r0, r1
    blo .Ltramp_bwd
    add r5, r1, r2
.Ltramp_fwd:
    ldr r3, [r0], #4
    str r3, [r1], #4
    cmp r1, r5
    blo .Ltramp_fwd
    bx r4
.Ltramp_bwd:
    add r0, r0, r2
    add r5, r1, r2
.Ltramp_bwd_loop:
    ldr r3, [r0, #-4]!
    str r3, [r5, #-4]!
    cmp r5, r1
    bhi .Ltramp_bwd_loop
    bx r4
.Ltramp_end:

.Lrelocated_entry:
    @ Zero .bss (_bss_start .. _bss_end)
    ldr r0, =_bss_start
    ldr r1, =_bss_end
    mov r2, #0
.Lbss_loop:
    cmp r0, r1
    strlo r2, [r0], #4
    blo .Lbss_loop

    @ Enter Rust Stage-0 hardware bringup
    bl bpmp_main

.Ldead_loop:
    b .Ldead_loop
"#
);
