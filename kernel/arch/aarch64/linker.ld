ENTRY(_start)

KERNEL_VIRT_BASE = 0xffffffff80000000;

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    data   PT_LOAD FLAGS(6); /* R | W */
}

SECTIONS
{
    . = KERNEL_VIRT_BASE;

    .text ALIGN(4K) :
    {
        *(.text .text.*)
    } :text

    . = ALIGN(4K);
    .rodata ALIGN(4K) :
    {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(4K);
    .data ALIGN(4K) :
    {
        *(.data .data.*)
    } :data

    /* AP identity tables require 16 KiB alignment (BootTable in smp.rs). */
    .bss ALIGN(16K) :
    {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
