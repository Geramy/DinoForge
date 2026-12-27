pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
#[allow(dead_code)]
pub const EM_X86_64: u16 = 62;
#[allow(dead_code)]
pub const EM_AARCH64: u16 = 183;
#[allow(dead_code)]
pub const EM_RISCV: u16 = 243;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

pub struct ParsedElf<'a> {
    bytes: &'a [u8],
    pub ehdr: Elf64Ehdr,
}

impl<'a> ParsedElf<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        #[cfg(target_arch = "x86_64")]
        let expected = Some(EM_X86_64);
        #[cfg(target_arch = "aarch64")]
        let expected = Some(EM_AARCH64);
        #[cfg(target_arch = "riscv64")]
        let expected = Some(EM_RISCV);
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )))]
        let expected = None;

        Self::parse_for_machine(bytes, expected)
    }

    pub fn parse_for_machine(
        bytes: &'a [u8],
        expected_machine: Option<u16>,
    ) -> Result<Self, &'static str> {
        if bytes.len() < core::mem::size_of::<Elf64Ehdr>() {
            return Err("ELF image truncated");
        }
        let ehdr = unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const Elf64Ehdr) };
        if &ehdr.e_ident[0..4] != b"\x7fELF" {
            return Err("invalid ELF magic");
        }
        if ehdr.e_ident[4] != 2 || ehdr.e_ident[5] != 1 {
            return Err("ELF must be 64-bit little-endian");
        }
        if !matches!(ehdr.e_machine, EM_X86_64 | EM_AARCH64 | EM_RISCV) {
            return Err("ELF e_machine unsupported (expected x86_64, aarch64, or riscv64)");
        }
        if let Some(expected) = expected_machine
            && ehdr.e_machine != expected
        {
            return Err(match expected {
                EM_X86_64 => "ELF e_machine mismatch (expected x86_64)",
                EM_AARCH64 => "ELF e_machine mismatch (expected aarch64)",
                EM_RISCV => "ELF e_machine mismatch (expected riscv64)",
                _ => "ELF e_machine mismatch",
            });
        }
        if (ehdr.e_phentsize as usize) < core::mem::size_of::<Elf64Phdr>() {
            return Err("unexpected ELF phentsize");
        }
        let ph_end = (ehdr.e_phoff as usize)
            .checked_add((ehdr.e_phentsize as usize) * (ehdr.e_phnum as usize))
            .ok_or("ELF program header overflow")?;
        if ph_end > bytes.len() {
            return Err("ELF program headers out of bounds");
        }
        Ok(Self { bytes, ehdr })
    }

    pub fn phdr(&self, idx: u16) -> Elf64Phdr {
        let off = (self.ehdr.e_phoff as usize) + (idx as usize) * (self.ehdr.e_phentsize as usize);
        unsafe { core::ptr::read_unaligned(self.bytes.as_ptr().add(off) as *const Elf64Phdr) }
    }

    pub fn segment_bytes(&self, ph: &Elf64Phdr) -> Result<&'a [u8], &'static str> {
        let start = ph.p_offset as usize;
        let end = start
            .checked_add(ph.p_filesz as usize)
            .ok_or("ELF segment overflow")?;
        if end > self.bytes.len() {
            return Err("ELF segment out of bounds");
        }
        Ok(&self.bytes[start..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
