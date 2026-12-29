use alloc::vec::Vec;
use kernel_hal::{
    Arch, FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

pub const PT_LOAD: u32 = 1;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub use runtime_abi::elf_sig::{
    AT_DINO_BOOT_CAP, AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY,
};
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_RANDOM: u64 = 25;
pub const AT_EXECFN: u64 = 31;

const PF_X: u32 = 1;
const PF_W: u32 = 2;

/// Standard ELF64 `e_machine` constants (architecture-neutral, zero `#[cfg(target_arch)]`).
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

/// Canonical lower-half user address bounds. `PT_LOAD` segments must stay strictly inside
/// `[USER_VA_MIN, USER_VA_MAX)` so malformed ELFs can never map the NULL page, the stack
/// guard page, or kernel higher-half memory.
pub const USER_VA_MIN: u64 = 0x1000;
pub const USER_VA_MAX: u64 = 0x0000_7FFF_0000_0000;

/// Number of mapped pages in the initial Ring-3 / EL0 / U-mode user stack (64 KiB on 4K pages).
pub const USER_STACK_PAGES: usize = 64;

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

/// Parsed `PT_TLS` thread-local storage template descriptor from a user ELF64 image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsTemplate {
    pub vaddr: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedUserImage {
    pub entry_va: u64,
    pub user_stack_top: u64,
    pub mapped_pages: usize,
    /// Unmapped guard page directly below the mapped user stack (`stack_base - PAGE_SIZE`).
    pub stack_guard_va: u64,
    /// Optional `PT_TLS` template segment if present in the ELF image.
    pub tls_template: Option<TlsTemplate>,
}

/// Alias for consumers referring to the loaded ELF descriptor as `LoadedUserElf`.
pub type LoadedUserElf = LoadedUserImage;

/// Maps an [`Arch::NAME`] string to its expected ELF64 `e_machine` value without any
/// `#[cfg(target_arch)]` conditional compilation.
pub fn expected_machine_for_arch_name(arch_name: &str) -> Option<u16> {
    match arch_name {
        "x86_64" => Some(EM_X86_64),
        "aarch64" => Some(EM_AARCH64),
        "riscv64" => Some(EM_RISCV),
        _ => None,
    }
}

#[inline]
const fn is_valid_user_range(start: u64, len: u64) -> bool {
    if start < USER_VA_MIN || start >= USER_VA_MAX {
        return false;
    }
    match start.checked_add(len) {
        Some(end) => end >= start && end <= USER_VA_MAX,
        None => false,
    }
}

#[inline]
const fn union_flags(a: PageFlags, b: PageFlags) -> PageFlags {
    PageFlags {
        readable: a.readable || b.readable,
        writable: a.writable || b.writable,
        executable: a.executable || b.executable,
        user: a.user && b.user,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    }
}

/// Loads a Ring-3 / EL0 / U-mode userspace ELF64 image with strict validation:
/// - Verifies ELF64 little-endian header and `e_machine == expected_machine`.
/// - Enforces all `PT_LOAD` segments and `e_entry` lie inside canonical lower-half user space
///   `[USER_VA_MIN, USER_VA_MAX)`.
/// - Handles overlapping `PT_LOAD` segments that share a page boundary by reusing the mapped
///   frame and unioning page permissions instead of failing with `AlreadyMapped`.
/// - Parses `PT_TLS` (type 7) into `tls_template`.
/// - Leaves an unmapped stack guard page directly below the user stack.
pub fn load_user_elf_checked<A: Arch, FA: FrameAllocator>(
    elf_bytes: &[u8],
    hhdm_offset: u64,
    expected_machine: u16,
    pt: &mut A::PageTable,
    alloc: &mut FA,
) -> Result<LoadedUserImage, HalError> {
    if elf_bytes.len() < core::mem::size_of::<Elf64Ehdr>() {
        return Err(HalError::Unsupported);
    }
    let ehdr = unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr() as *const Elf64Ehdr) };
    // Magic "\x7fELF", ELFCLASS64 (2), ELFDATA2LSB (1)
    if &ehdr.e_ident[0..4] != b"\x7fELF" || ehdr.e_ident[4] != 2 || ehdr.e_ident[5] != 1 {
        return Err(HalError::Unsupported);
    }
    if ehdr.e_machine != expected_machine {
        return Err(HalError::Unsupported);
    }
    if (ehdr.e_phentsize as usize) < core::mem::size_of::<Elf64Phdr>() {
        return Err(HalError::Unsupported);
    }
    if ehdr.e_entry < USER_VA_MIN || ehdr.e_entry >= USER_VA_MAX {
        return Err(HalError::Unsupported);
    }

    let ps = A::PAGE_SIZE as u64;
    let mut mapped_pages = 0usize;
    let mut owned_pages: Vec<(u64, PhysAddr, PageFlags)> = Vec::new();
    let mut tls_template: Option<TlsTemplate> = None;

    for idx in 0..ehdr.e_phnum {
        let ph_off = (ehdr.e_phoff as usize)
            .checked_add((idx as usize).checked_mul(ehdr.e_phentsize as usize).ok_or(HalError::Unsupported)?)
            .ok_or(HalError::Unsupported)?;
        let ph_end = ph_off
            .checked_add(core::mem::size_of::<Elf64Phdr>())
            .ok_or(HalError::Unsupported)?;
        if ph_end > elf_bytes.len() {
            return Err(HalError::Unsupported);
        }
        let ph = unsafe {
            core::ptr::read_unaligned(elf_bytes.as_ptr().add(ph_off) as *const Elf64Phdr)
        };

        if ph.p_type == PT_TLS {
            if ph.p_filesz > ph.p_memsz {
                return Err(HalError::Unsupported);
            }
            let file_end = (ph.p_offset as usize)
                .checked_add(ph.p_filesz as usize)
                .ok_or(HalError::Unsupported)?;
            if file_end > elf_bytes.len() {
                return Err(HalError::Unsupported);
            }
            if ph.p_memsz > 0 && !is_valid_user_range(ph.p_vaddr, ph.p_memsz) {
                return Err(HalError::Unsupported);
            }
            tls_template = Some(TlsTemplate {
                vaddr: ph.p_vaddr,
                file_offset: ph.p_offset,
                file_size: ph.p_filesz,
                mem_size: ph.p_memsz,
                align: ph.p_align.max(1),
            });
            continue;
        }

        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        if ph.p_filesz > ph.p_memsz {
            return Err(HalError::Unsupported);
        }
        let seg_file_bytes_end = (ph.p_offset as usize)
            .checked_add(ph.p_filesz as usize)
            .ok_or(HalError::Unsupported)?;
        if seg_file_bytes_end > elf_bytes.len() {
            return Err(HalError::Unsupported);
        }
        if !is_valid_user_range(ph.p_vaddr, ph.p_memsz) {
            return Err(HalError::Unsupported);
        }

        let va_start = ph.p_vaddr & !(ps - 1);
        let seg_end = ph
            .p_vaddr
            .checked_add(ph.p_memsz)
            .ok_or(HalError::Unsupported)?;
        let va_end = seg_end
            .checked_add(ps - 1)
            .ok_or(HalError::Unsupported)?
            & !(ps - 1);
        if va_start < USER_VA_MIN || va_end > USER_VA_MAX {
            return Err(HalError::Unsupported);
        }
        let num_pages = ((va_end - va_start) / ps) as usize;

        let flags = PageFlags {
            readable: true,
            writable: (ph.p_flags & PF_W) != 0,
            executable: (ph.p_flags & PF_X) != 0,
            user: true,
            global: false,
            mem_type: MemoryType::NormalWriteBack,
        };

        for p in 0..num_pages {
            let page_va = va_start + (p as u64) * ps;
            let mut page_executable = flags.executable;
            let frame_pa = if let Some(existing_pa) = pt.translate(VirtAddr::new(page_va)) {
                // Overlapping PT_LOAD segment sharing this page boundary: reuse our mapped frame
                // and union page permissions instead of failing with AlreadyMapped.
                let pos = owned_pages
                    .iter()
                    .position(|(va, _, _)| *va == page_va)
                    .ok_or(HalError::AlreadyMapped)?;
                let (_, _, prev_flags) = owned_pages[pos];
                let merged = union_flags(prev_flags, flags);
                page_executable = merged.executable;
                if merged != prev_flags {
                    pt.unmap(VirtAddr::new(page_va))?;
                    pt.map(VirtAddr::new(page_va), existing_pa, merged, PageSize::Base, alloc)?;
                    owned_pages[pos].2 = merged;
                }
                existing_pa
            } else {
                let pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
                let frame_virt = (hhdm_offset + pa.as_u64()) as *mut u8;
                unsafe { core::ptr::write_bytes(frame_virt, 0, A::PAGE_SIZE) };
                pt.map(VirtAddr::new(page_va), pa, flags, PageSize::Base, alloc)?;
                owned_pages.push((page_va, pa, flags));
                mapped_pages += 1;
                pa
            };

            let frame_virt = (hhdm_offset + frame_pa.as_u64()) as *mut u8;

            // Zero only the new segment's BSS span intersecting this page (important when
            // sharing a page boundary so we don't clobber the earlier segment's bytes).
            let seg_file_start = ph.p_vaddr;
            let seg_file_end = ph.p_vaddr + ph.p_filesz;
            let bss_start = page_va.max(seg_file_end);
            let bss_end = (page_va + ps).min(seg_end);
            if bss_end > bss_start {
                let dst_off = (bss_start - page_va) as usize;
                let len = (bss_end - bss_start) as usize;
                unsafe { core::ptr::write_bytes(frame_virt.add(dst_off), 0, len) };
            }

            // Copy overlapping file bytes into this page.
            let copy_start = page_va.max(seg_file_start);
            let copy_end = (page_va + ps).min(seg_file_end);
            if copy_end > copy_start {
                let dst_off = (copy_start - page_va) as usize;
                let src_off = (ph.p_offset + (copy_start - seg_file_start)) as usize;
                let len = (copy_end - copy_start) as usize;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        elf_bytes.as_ptr().add(src_off),
                        frame_virt.add(dst_off),
                        len,
                    );
                }
            }
            if page_executable {
                A::flush_icache_range(frame_virt as u64, A::PAGE_SIZE);
            }
        }
    }

    // Reserve an unmapped stack guard page directly at `USER_VA_MAX`, and map `USER_STACK_PAGES`
    // immediately above it so stack overflow traps cleanly on the unmapped guard page.
    let stack_guard_va = USER_VA_MAX;
    if pt.translate(VirtAddr::new(stack_guard_va)).is_some() {
        return Err(HalError::AlreadyMapped);
    }
    let stack_base = stack_guard_va + ps;
    let stack_flags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };
    for p in 0..USER_STACK_PAGES {
        let frame_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        unsafe {
            core::ptr::write_bytes((hhdm_offset + frame_pa.as_u64()) as *mut u8, 0, A::PAGE_SIZE);
        }
        pt.map(
            VirtAddr::new(stack_base + (p as u64) * ps),
            frame_pa,
            stack_flags,
            PageSize::Base,
            alloc,
        )?;
        mapped_pages += 1;
    }

    let user_stack_top =
        stack_base + (USER_STACK_PAGES as u64) * ps - A::USER_STACK_ENTRY_OFFSET;
    Ok(LoadedUserImage {
        entry_va: ehdr.e_entry,
        user_stack_top,
        mapped_pages,
        stack_guard_va,
        tls_template,
    })
}

/// Backward-compatible wrapper deriving `expected_machine` from `A::NAME`.
pub fn load_user_elf<A: Arch, FA: FrameAllocator>(
    elf_bytes: &[u8],
    hhdm_offset: u64,
    pt: &mut A::PageTable,
    alloc: &mut FA,
) -> Result<LoadedUserImage, HalError> {
    let expected = expected_machine_for_arch_name(A::NAME).ok_or(HalError::Unsupported)?;
    load_user_elf_checked::<A, FA>(elf_bytes, hhdm_offset, expected, pt, alloc)
}

/// Verifies ELF64 `.dinoforge.sig` via `kernel-crypto-pki` before mapping segments into `pt`.
pub fn load_user_elf_verified<A: Arch, FA: FrameAllocator>(
    elf_bytes: &[u8],
    hhdm_offset: u64,
    pt: &mut A::PageTable,
    alloc: &mut FA,
    verifier: &kernel_crypto_pki::PkiVerifier,
    required_class: Option<kernel_crypto_pki::ArtifactClass>,
    clock: kernel_crypto_pki::ValidityClock,
    policy: runtime_abi::elf_sig::ElfVerifyPolicy,
) -> Result<(LoadedUserImage, crate::elf_audit::ElfTrustVerdict), HalError> {
    let verdict = crate::elf_audit::verify_elf64_signature_bytes(
        verifier,
        elf_bytes,
        required_class,
        clock,
        policy,
    )
    .map_err(|_| HalError::Unsupported)?;
    let img = load_user_elf::<A, FA>(elf_bytes, hhdm_offset, pt, alloc)?;
    Ok((img, verdict))
}
