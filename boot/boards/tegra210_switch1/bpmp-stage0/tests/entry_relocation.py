#!/usr/bin/env python3
"""Execute the linked BPMP entry at alternate load addresses in ARM emulation.

Usage: python3 tests/entry_relocation.py path/to/bpmp-stage0.bin
Requires the pinned CI test dependency ``unicorn==2.1.4``.
"""

import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_PC


IRAM_BASE = 0x4000_0000
IRAM_SIZE = 0x40000
PAYLOAD_BASE = 0x4001_0000
UPPER_IRAM = 0x4003_F000
HEADER_BRANCH = 0xEA00_000E


def check_relocation(image: bytes, source: int) -> None:
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.mem_map(IRAM_BASE, IRAM_SIZE)
    if source >= 0xC000_0000:
        cpu.mem_map(0xC000_0000, 0x20000)
    cpu.mem_write(source, image)
    cpu.reg_write(UC_ARM_REG_PC, source)
    cpu.reg_write(UC_ARM_REG_CPSR, 0xD3)

    state = {"scratch": False, "reached": False, "copy_matches": False}

    def on_instruction(emulator: Uc, address: int, _size: int, _user: object) -> None:
        if UPPER_IRAM <= address < IRAM_BASE + IRAM_SIZE:
            state["scratch"] = True
        if state["scratch"] and PAYLOAD_BASE + 0x40 <= address < PAYLOAD_BASE + len(image):
            state["reached"] = True
            state["copy_matches"] = bytes(emulator.mem_read(PAYLOAD_BASE, len(image))) == image
            emulator.emu_stop()

    cpu.hook_add(UC_HOOK_CODE, on_instruction)
    try:
        cpu.emu_start(source, 0, count=100_000)
    except UcError as exc:
        raise AssertionError(f"load at {source:#x} failed at PC={cpu.reg_read(UC_ARM_REG_PC):#x}: {exc}") from exc

    assert state["scratch"], f"load at {source:#x} never executed the upper-IRAM copier"
    assert state["reached"], f"load at {source:#x} never entered the relocated image"
    assert state["copy_matches"], f"load at {source:#x} corrupted the relocated image"
    print(f"PASS BPMP relocation from {source:#x} -> {PAYLOAD_BASE:#x}")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} bpmp-stage0.bin", file=sys.stderr)
        return 2
    image = Path(sys.argv[1]).read_bytes()
    assert 0x40 < len(image) <= 126 * 1024
    assert int.from_bytes(image[:4], "little") == HEADER_BRANCH
    assert image[4:12] == b"DFSW1PL\0"
    assert int.from_bytes(image[0x38:0x3C], "little") == len(image)

    # Disjoint IRAM, both overlapping directions, and SDRAM chainloading.
    for source in (0x4003_0000, 0x4001_2000, 0x4001_0100, 0x4000_F000, 0x4000_FFF0, 0xC000_0000):
        check_relocation(image, source)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
