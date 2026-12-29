use dinoforge_boot::elf::{EM_AARCH64, EM_RISCV, EM_X86_64, ParsedElf};

fn make_minimal_elf(machine: u16) -> [u8; 128] {
    let mut buf = [0u8; 128];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[24..32].copy_from_slice(&0xffff_ffff_8000_0000u64.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    buf
}

#[test]
fn elf_parser_accepts_x86_64_aarch64_and_riscv64() {
    let x86 = make_minimal_elf(EM_X86_64);
    assert_eq!(
        ParsedElf::parse_for_machine(&x86, Some(EM_X86_64))
            .unwrap()
            .ehdr
            .e_machine,
        62
    );

    let arm = make_minimal_elf(EM_AARCH64);
    assert_eq!(
        ParsedElf::parse_for_machine(&arm, Some(EM_AARCH64))
            .unwrap()
            .ehdr
            .e_machine,
        183
    );

    let rv = make_minimal_elf(EM_RISCV);
    assert_eq!(
        ParsedElf::parse_for_machine(&rv, Some(EM_RISCV))
            .unwrap()
            .ehdr
            .e_machine,
        243
    );

    let bad = make_minimal_elf(40); // ARM32
    assert!(ParsedElf::parse_for_machine(&bad, None).is_err());
}
