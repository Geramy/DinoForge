use kernel_hal::PageFlags;
use runtime_abi::syscall::{Errno, PROT_R, PROT_W, PROT_X};

use super::aspace::DemandAddressSpace;
use super::types::{DEFAULT_PIE_LOAD_BIAS, DEMAND_PAGE_SIZE, DemandVma};
use crate::user_elf::{
    ET_DYN, ET_EXEC, Elf64Ehdr, Elf64Phdr, PT_GNU_RELRO, PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS,
    TlsTemplate, USER_VA_MAX, USER_VA_MIN,
};

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// File-offset span of a `PT_INTERP` dynamic linker path inside an ELF64 binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterpSpan {
    pub file_offset: u64,
    pub file_size: u64,
}

/// `PT_GNU_RELRO` descriptor from an ELF64 binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelroSpan {
    pub vaddr: u64,
    pub mem_size: u64,
}

/// Parsed demand-paging plan for an ELF64 executable (zero segment bodies loaded upfront).
#[derive(Debug, Clone)]
pub struct DemandElfPlan {
    pub entry_va: u64,
    pub machine: u16,
    pub e_type: u16,
    pub load_bias: u64,
    pub phdr_va: u64,
    pub phent_size: u16,
    pub phdr_count: u16,
    pub tls_template: Option<TlsTemplate>,
    pub interp: Option<InterpSpan>,
    pub relro: Option<RelroSpan>,
    pub address_space: DemandAddressSpace,
    pub load_segment_count: usize,
}

/// Materialized single 4 KiB page ready to install into a hardware [`PageTable`](kernel_hal::PageTable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandFaultPage {
    pub page_va: u64,
    pub flags: u32,
    pub page_flags: PageFlags,
    pub file_id: u32,
    pub file_page_offset: u64,
    pub is_shared_ro: bool,
    pub bytes_read_from_file: usize,
    pub bytes_zero_filled: usize,
    pub frame_data: [u8; DEMAND_PAGE_SIZE as usize],
}

#[inline]
const fn is_valid_user_span(start: u64, len: u64) -> bool {
    if start < USER_VA_MIN || start >= USER_VA_MAX {
        return false;
    }
    match start.checked_add(len) {
        Some(end) => end >= start && end <= USER_VA_MAX,
        None => false,
    }
}

/// Parses an ELF64 header and program header table into a [`DemandElfPlan`] **without** reading
/// segment bodies upfront.
pub fn parse_elf64_to_demand_vmas(
    elf_header_and_phdrs: &[u8],
    file_id: u32,
) -> Result<DemandElfPlan, i64> {
    parse_elf64_to_demand_vmas_into(
        elf_header_and_phdrs,
        file_id,
        None,
        DemandAddressSpace::new(),
    )
}

/// Parses an ELF64 image with an optional explicit `load_bias_override` (used for `PT_INTERP`
/// at `DEFAULT_INTERP_LOAD_BASE`) and appends its `PT_LOAD` VMAs into `aspace`.
pub fn parse_elf64_to_demand_vmas_into(
    elf_header_and_phdrs: &[u8],
    file_id: u32,
    load_bias_override: Option<u64>,
    mut aspace: DemandAddressSpace,
) -> Result<DemandElfPlan, i64> {
    if elf_header_and_phdrs.len() < core::mem::size_of::<Elf64Ehdr>() {
        return Err(Errno::Inval as i64);
    }
    let ehdr =
        unsafe { core::ptr::read_unaligned(elf_header_and_phdrs.as_ptr() as *const Elf64Ehdr) };
    if &ehdr.e_ident[0..4] != b"\x7fELF" || ehdr.e_ident[4] != 2 || ehdr.e_ident[5] != 1 {
        return Err(Errno::Inval as i64);
    }
    if (ehdr.e_phentsize as usize) < core::mem::size_of::<Elf64Phdr>() {
        return Err(Errno::Inval as i64);
    }
    if ehdr.e_type != ET_EXEC && ehdr.e_type != ET_DYN {
        return Err(Errno::Inval as i64);
    }

    let mut min_load_vaddr = u64::MAX;
    for idx in 0..ehdr.e_phnum {
        let ph_off = (ehdr.e_phoff as usize)
            .checked_add(
                (idx as usize)
                    .checked_mul(ehdr.e_phentsize as usize)
                    .ok_or(Errno::Inval as i64)?,
            )
            .ok_or(Errno::Inval as i64)?;
        let ph_end = ph_off
            .checked_add(core::mem::size_of::<Elf64Phdr>())
            .ok_or(Errno::Inval as i64)?;
        if ph_end > elf_header_and_phdrs.len() {
            return Err(Errno::Inval as i64);
        }
        let ph = unsafe {
            core::ptr::read_unaligned(
                elf_header_and_phdrs.as_ptr().add(ph_off) as *const Elf64Phdr
            )
        };
        if ph.p_type == PT_LOAD && ph.p_memsz > 0 && ph.p_vaddr < min_load_vaddr {
            min_load_vaddr = ph.p_vaddr;
        }
    }

    let load_bias = match load_bias_override {
        Some(b) => b,
        None if ehdr.e_type == ET_DYN && min_load_vaddr < USER_VA_MIN => DEFAULT_PIE_LOAD_BIAS,
        None => 0,
    };

    let entry_va = ehdr
        .e_entry
        .checked_add(load_bias)
        .ok_or(Errno::Inval as i64)?;
    if entry_va < USER_VA_MIN || entry_va >= USER_VA_MAX {
        return Err(Errno::Inval as i64);
    }

    let mut tls_template: Option<TlsTemplate> = None;
    let mut interp: Option<InterpSpan> = None;
    let mut relro: Option<RelroSpan> = None;
    let mut pt_phdr_va: Option<u64> = None;
    let mut first_load_base: Option<(u64, u64)> = None;
    let mut load_segment_count = 0usize;

    for idx in 0..ehdr.e_phnum {
        let ph_off = (ehdr.e_phoff as usize)
            .checked_add(
                (idx as usize)
                    .checked_mul(ehdr.e_phentsize as usize)
                    .ok_or(Errno::Inval as i64)?,
            )
            .ok_or(Errno::Inval as i64)?;
        let ph = unsafe {
            core::ptr::read_unaligned(
                elf_header_and_phdrs.as_ptr().add(ph_off) as *const Elf64Phdr
            )
        };

        match ph.p_type {
            PT_INTERP => {
                if ph.p_filesz > 0 && ph.p_filesz <= 256 {
                    interp = Some(InterpSpan {
                        file_offset: ph.p_offset,
                        file_size: ph.p_filesz,
                    });
                }
            }
            PT_PHDR => {
                pt_phdr_va = ph.p_vaddr.checked_add(load_bias);
            }
            PT_GNU_RELRO => {
                if let Some(va) = ph.p_vaddr.checked_add(load_bias) {
                    relro = Some(RelroSpan {
                        vaddr: va,
                        mem_size: ph.p_memsz,
                    });
                }
            }
            PT_TLS => {
                if ph.p_filesz > ph.p_memsz || ph.p_offset.checked_add(ph.p_filesz).is_none() {
                    return Err(Errno::Inval as i64);
                }
                let tls_vaddr = ph
                    .p_vaddr
                    .checked_add(load_bias)
                    .ok_or(Errno::Inval as i64)?;
                if ph.p_memsz > 0 && !is_valid_user_span(tls_vaddr, ph.p_memsz) {
                    return Err(Errno::Inval as i64);
                }
                tls_template = Some(TlsTemplate {
                    vaddr: tls_vaddr,
                    file_offset: ph.p_offset,
                    file_size: ph.p_filesz,
                    mem_size: ph.p_memsz,
                    align: ph.p_align.max(1),
                });
            }
            PT_LOAD if ph.p_memsz > 0 => {
                if ph.p_filesz > ph.p_memsz || ph.p_offset.checked_add(ph.p_filesz).is_none() {
                    return Err(Errno::Inval as i64);
                }
                let vaddr = ph
                    .p_vaddr
                    .checked_add(load_bias)
                    .ok_or(Errno::Inval as i64)?;
                if !is_valid_user_span(vaddr, ph.p_memsz) {
                    return Err(Errno::Inval as i64);
                }
                if first_load_base.is_none() {
                    first_load_base = Some((vaddr, ph.p_offset));
                }

                let mut flags = 0u32;
                if (ph.p_flags & PF_R) != 0 {
                    flags |= PROT_R;
                }
                if (ph.p_flags & PF_W) != 0 {
                    flags |= PROT_W;
                }
                if (ph.p_flags & PF_X) != 0 {
                    flags |= PROT_X;
                }
                if flags == 0 {
                    flags = PROT_R;
                }
                if (flags & PROT_W) != 0 && (flags & PROT_X) != 0 {
                    return Err(Errno::Perm as i64);
                }

                let start_va = vaddr & !(DEMAND_PAGE_SIZE - 1);
                let seg_end = vaddr
                    .checked_add(ph.p_memsz)
                    .ok_or(Errno::Inval as i64)?;
                let end_va = seg_end
                    .checked_add(DEMAND_PAGE_SIZE - 1)
                    .ok_or(Errno::Inval as i64)?
                    & !(DEMAND_PAGE_SIZE - 1);
                if start_va < USER_VA_MIN || end_va > USER_VA_MAX {
                    return Err(Errno::Inval as i64);
                }

                aspace.add_vma(DemandVma {
                    start_va,
                    end_va,
                    seg_va_base: vaddr,
                    file_offset: ph.p_offset,
                    file_size: ph.p_filesz,
                    mem_size: ph.p_memsz,
                    flags,
                    file_id,
                    is_shared_ro: (flags & PROT_W) == 0 && file_id != 0,
                    was_writable: (flags & PROT_W) != 0,
                })?;
                load_segment_count += 1;
            }
            _ => {}
        }
    }

    if load_segment_count == 0 {
        return Err(Errno::Inval as i64);
    }

    let phdr_va = pt_phdr_va.unwrap_or_else(|| {
        first_load_base
            .map(|(va, off)| va.saturating_add(ehdr.e_phoff.saturating_sub(off)))
            .unwrap_or(0)
    });

    Ok(DemandElfPlan {
        entry_va,
        machine: ehdr.e_machine,
        e_type: ehdr.e_type,
        load_bias,
        phdr_va,
        phent_size: ehdr.e_phentsize,
        phdr_count: ehdr.e_phnum,
        tls_template,
        interp,
        relro,
        address_space: aspace,
        load_segment_count,
    })
}
