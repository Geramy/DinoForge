/* NVIDIA Tegra X1 (T210 / T210B01) BPMP ARM7TDMI Stage-0 IRAM Linker Script
 *
 * IRAM payload window: 0x4001_0000 .. 0x4002_F800 (126 KiB hard ceiling,
 * well inside Tegra X1's 196,608-byte IRAM span 0x4001_0000 .. 0x4004_0000,
 * leaving top IRAM free for the BPMP stack at 0x4003_F000).
 */

ENTRY(_header)

MEMORY
{
    IRAM (rwx) : ORIGIN = 0x40010000, LENGTH = 126K
}

SECTIONS
{
    . = ORIGIN(IRAM);
    _payload_start = .;

    .text.header 0x40010000 : ALIGN(4)
    {
        KEEP(*(.text.header))
    } > IRAM

    ASSERT(. == 0x40010040, "BPMP Stage-0 .text.header must be exactly 64 bytes (0x40010000..0x40010040)")

    .text.entry 0x40010040 : ALIGN(4)
    {
        KEEP(*(.text.entry))
    } > IRAM

    .text : ALIGN(4)
    {
        *(.text .text.*)
    } > IRAM

    .rodata : ALIGN(4)
    {
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > IRAM

    .data : ALIGN(4)
    {
        *(.data .data.*)
        . = ALIGN(4);
    } > IRAM

    _payload_end = .;
    _payload_size = _payload_end - _payload_start;
    ASSERT(_payload_start >= 0x40010000, "BPMP Stage-0 iram_entry must be >= 0x40010000")
    ASSERT(_payload_end <= 0x4003F000 - 4096, "BPMP Stage-0 payload encroaches on 4 KiB stack guard")

    .bss (NOLOAD) : ALIGN(4)
    {
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        _bss_end = .;
    } > IRAM
    ASSERT(_bss_end <= 0x4003F000 - 4096, "BPMP Stage-0 BSS encroaches on 4 KiB stack guard")

    /DISCARD/ :
    {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
        *(.debug*)
    }
}
