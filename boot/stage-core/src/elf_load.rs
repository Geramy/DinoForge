//! Arch-neutral ELF64 parser and `PT_LOAD` segment mapper.

use crate::board::PlatformBootBoard;
use crate::paging::{PTE_NO_EXECUTE, PTE_WRITABLE, PageTableBuilder};

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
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
#[derive(Debug, Clone, Copy)]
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

/// Summary of loaded kernel ELF64 `PT_LOAD` mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfLoadLayout {
    pub entry_virt: u64,
    pub first_phys: u64,
    pub min_va: u64,
    pub max_va: u64,
}

/// Borrowed view over a validated 64-bit little-endian ELF image.
pub struct ParsedElf<'a> {
    bytes: &'a [u8],
    pub ehdr: Elf64Ehdr,
}

impl<'a> ParsedElf<'a> {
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
        let ph_table_bytes = (ehdr.e_phentsize as usize)
            .checked_mul(ehdr.e_phnum as usize)
            .ok_or("ELF program header table size overflow")?;
        let ph_end = usize::try_from(ehdr.e_phoff)
            .map_err(|_| "ELF program header offset overflow")?
            .checked_add(ph_table_bytes)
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
        if ph.p_filesz > ph.p_memsz {
            return Err("ELF PT_LOAD p_filesz exceeds p_memsz");
        }
        let start = usize::try_from(ph.p_offset).map_err(|_| "ELF segment offset overflow")?;
        let filesz = usize::try_from(ph.p_filesz).map_err(|_| "ELF segment filesz overflow")?;
        let end = start.checked_add(filesz).ok_or("ELF segment overflow")?;
        if end > self.bytes.len() {
            return Err("ELF segment out of bounds");
        }
        Ok(&self.bytes[start..end])
    }
}

/// Allocates physical pages via `board`, copies ELF64 `PT_LOAD` segments, zeroes BSS,
/// flushes D-cache to PoU, and maps each page into `pt` with W^X attributes.
pub fn load_elf64_segments<B: PlatformBootBoard>(
    board: &mut B,
    pt: &mut PageTableBuilder,
    elf_bytes: &[u8],
) -> Result<ElfLoadLayout, &'static str> {
    let parsed = ParsedElf::parse_for_machine(elf_bytes, Some(board.elf_machine()))?;
    let page_size = board.page_size().max(4096);
    let page_mask = page_size - 1;
    let page_size_usize = usize::try_from(page_size).map_err(|_| "invalid page size")?;

    let mut first_phys = u64::MAX;
    let mut min_va = u64::MAX;
    let mut max_va = 0u64;

    for idx in 0..parsed.ehdr.e_phnum {
        let ph = parsed.phdr(idx);
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let src = parsed.segment_bytes(&ph)?;
        let page_off = (ph.p_vaddr & page_mask) as usize;
        let memsz = usize::try_from(ph.p_memsz).map_err(|_| "ELF p_memsz overflow")?;
        let span = page_off
            .checked_add(memsz)
            .ok_or("ELF segment span overflow")?;
        let num_pages = span.div_ceil(page_size_usize);
        let seg_phys = board.alloc_zeroed_pages(num_pages)?;

        if first_phys == u64::MAX {
            first_phys = seg_phys;
        }
        let va_start = ph.p_vaddr & !page_mask;
        let va_end = ph
            .p_vaddr
            .checked_add(ph.p_memsz)
            .and_then(|v| v.checked_add(page_mask))
            .map(|v| v & !page_mask)
            .ok_or("ELF segment VA overflow")?;
        if va_start < min_va {
            min_va = va_start;
        }
        if va_end > max_va {
            max_va = va_end;
        }

        if !src.is_empty() {
            unsafe {
                let dst = board.phys_to_ptr(seg_phys).add(page_off);
                core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
            }
        }
        board.clean_dcache_pou(seg_phys, num_pages * page_size_usize);

        let mut flags = 0u64;
        if (ph.p_flags & PF_W) != 0 {
            flags |= PTE_WRITABLE;
        }
        if (ph.p_flags & PF_X) == 0 {
            flags |= PTE_NO_EXECUTE;
        }
        for p in 0..num_pages {
            let offset = (p as u64) * page_size;
            pt.map_4k(va_start + offset, seg_phys + offset, flags)?;
        }
    }

    if first_phys == u64::MAX {
        return Err("KERNEL.ELF contained no PT_LOAD segments");
    }

    Ok(ElfLoadLayout {
        entry_virt: parsed.ehdr.e_entry,
        first_phys,
        min_va,
        max_va,
    })
}
