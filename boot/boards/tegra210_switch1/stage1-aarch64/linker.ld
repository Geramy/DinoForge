/* Linker script for Nintendo Switch 1 (Tegra X1 T210/T210B01) AArch64 Stage-1 DinoBoot.
 *
 * Load & execution base: 0x8008_0000 (CCPLEX Cortex-A57 Core 0 entry after BPMP wake,
 * also compatible with QEMU -kernel and -device loader,addr=0x80080000).
 */

ENTRY(_start)

SECTIONS
{
    . = 0x80080000;
    _image_start = .;

    .text.header : ALIGN(4) {
        KEEP(*(.text.header))
    }

    ASSERT(SIZEOF(.text.header) == 0x40, "ARM64 Image header must be exactly 64 bytes")
    . = _image_start + 0x40;

    .text.entry : ALIGN(4) {
        KEEP(*(.text.entry))
    }

    . = ALIGN(2048);
    __el3_monitor_start = .;
    .text.el3_monitor : ALIGN(2048) {
        KEEP(*(.text.el3_monitor))
    }
    ASSERT(SIZEOF(.text.el3_monitor) <= 0xE000, "EL3 resident monitor overlaps PSCI state")
    . = ALIGN(8);
    __el3_monitor_end = .;

    .text : ALIGN(16) {
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
        *(.got .got.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    . = ALIGN(16);
    __bss_start = .;
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
    }
    . = ALIGN(16);
    __bss_end = .;

    . = ALIGN(4096);
    __heap_start = .;
    .heap (NOLOAD) : ALIGN(4096) {
        KEEP(*(.heap .heap.*))
    }
    . = ALIGN(4096);
    __heap_end = .;

    . = ALIGN(16);
    __stack_bottom = .;
    . += 0x20000; /* 128 KiB EL1 boot stack */
    . = ALIGN(16);
    __stack_top = .;

    . = ALIGN(4096);
    _image_end = .;
    _image_size = _image_end - _image_start;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
