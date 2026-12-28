//! Demand-Paged ELF64 & File-Backed VMA Loader.
//!
//! Parses ELF64 `PT_LOAD` headers without eagerly reading segment bodies into RAM,
//! enforces strict W^X (`PROT_W | PROT_X` rejected), and resolves single-page 4 KiB
//! demand faults on first touch with automatic `.bss` zero-fill and telemetry.
//!
//! Pure `#![no_std]`, zero `dyn` dispatch, zero `#[cfg(target_arch)]`.

use crate::user_elf::{PT_LOAD, PT_TLS, TlsTemplate, USER_VA_MAX, USER_VA_MIN};
use kernel_hal::{
    Arch, FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};
use runtime_abi::syscall::Errno;

pub use runtime_abi::syscall::{PROT_R, PROT_W, PROT_X};

/// Architectural base page size used for demand-paged VMAs (4 KiB).
pub const DEMAND_PAGE_SIZE: u64 = 4096;

/// Maximum number of demand-paged VMAs tracked per process address space.
pub const MAX_DEMAND_VMAS: usize = 64;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

/// Virtual Memory Area backed by a file range (ELF `PT_LOAD` segment or `VmoMapFile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemandVma {
    /// Page-aligned inclusive start virtual address.
    pub start_va: u64,
    /// Page-aligned exclusive end virtual address.
    pub end_va: u64,
    /// Exact unaligned virtual address corresponding to `file_offset` (equal to `start_va` for
    /// page-aligned mappings).
    pub seg_va_base: u64,
    /// Byte offset inside the backing file where initialized segment bytes begin.
    pub file_offset: u64,
    /// Number of initialized bytes in the backing file.
    pub file_size: u64,
    /// Total virtual size of the segment (bytes `[file_size..mem_size)` are zero-filled `.bss`).
    pub mem_size: u64,
    /// Protection flags (`PROT_R | PROT_W | PROT_X`), strictly enforcing W^X.
    pub flags: u32,
    /// Opaque backing file identifier (inode ID or capability handle ID).
    pub file_id: u32,
}

impl DemandVma {
    /// Constructs a page-aligned file-backed VMA (e.g., for `VmoMapFile` or aligned segments).
    pub const fn new_aligned(
        start_va: u64,
        end_va: u64,
        file_offset: u64,
        file_size: u64,
        mem_size: u64,
        flags: u32,
        file_id: u32,
    ) -> Self {
        Self {
            start_va,
            end_va,
            seg_va_base: start_va,
            file_offset,
            file_size,
            mem_size,
            flags,
            file_id,
        }
    }

    #[inline]
    pub const fn contains(&self, va: u64) -> bool {
        va >= self.start_va && va < self.end_va
    }

    #[inline]
    pub const fn violates_wx(&self) -> bool {
        (self.flags & PROT_W) != 0 && (self.flags & PROT_X) != 0
    }

    #[inline]
    pub const fn to_page_flags(&self) -> PageFlags {
        PageFlags {
            readable: (self.flags & PROT_R) != 0 || (self.flags & (PROT_W | PROT_X)) != 0,
            writable: (self.flags & PROT_W) != 0,
            executable: (self.flags & PROT_X) != 0,
            user: true,
            global: false,
            mem_type: MemoryType::NormalWriteBack,
        }
    }
}

/// Bounded per-process demand-paged address space (up to 64 VMAs) with strict W^X enforcement
/// and demand-paging telemetry.
#[derive(Debug, Clone)]
pub struct DemandAddressSpace {
    vmas: [Option<DemandVma>; MAX_DEMAND_VMAS],
    vma_count: usize,
    /// Total virtual bytes covered by registered VMAs.
    pub total_mapped_bytes: u64,
    /// Number of 4 KiB pages faulted in on demand.
    pub demand_pages_faulted: u64,
    /// Total bytes materialized via demand faults (`demand_pages_faulted * 4096`).
    pub demand_bytes_faulted: u64,
    /// Bytes saved by avoiding eager loading (`total_mapped_bytes - demand_bytes_faulted`).
    pub demand_bytes_saved: u64,
}

impl Default for DemandAddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl DemandAddressSpace {
    pub const fn new() -> Self {
        Self {
            vmas: [None; MAX_DEMAND_VMAS],
            vma_count: 0,
            total_mapped_bytes: 0,
            demand_pages_faulted: 0,
            demand_bytes_faulted: 0,
            demand_bytes_saved: 0,
        }
    }

    pub fn clear(&mut self) {
        self.vmas = [None; MAX_DEMAND_VMAS];
        self.vma_count = 0;
        self.total_mapped_bytes = 0;
        self.demand_pages_faulted = 0;
        self.demand_bytes_faulted = 0;
        self.demand_bytes_saved = 0;
    }

    #[inline]
    pub const fn vma_count(&self) -> usize {
        self.vma_count
    }

    /// Inserts a validated [`DemandVma`] into the address space.
    ///
    /// Rejects:
    /// - `PROT_W | PROT_X` (strict W^X violation -> `Errno::Perm`)
    /// - Unaligned or out-of-range user VAs, or `file_size > mem_size` (`Errno::Inval`)
    /// - Overlapping address ranges (`Errno::Busy`)
    /// - Full VMA table (`Errno::NoMem`)
    pub fn add_vma(&mut self, vma: DemandVma) -> Result<(), i64> {
        if vma.violates_wx() {
            return Err(Errno::Perm as i64);
        }
        if (vma.flags & !(PROT_R | PROT_W | PROT_X)) != 0 || vma.flags == 0 {
            return Err(Errno::Inval as i64);
        }
        if vma.start_va < USER_VA_MIN || vma.end_va > USER_VA_MAX || vma.start_va >= vma.end_va {
            return Err(Errno::Inval as i64);
        }
        if (vma.start_va & (DEMAND_PAGE_SIZE - 1)) != 0
            || (vma.end_va & (DEMAND_PAGE_SIZE - 1)) != 0
        {
            return Err(Errno::Inval as i64);
        }
        if vma.seg_va_base < vma.start_va || vma.seg_va_base >= vma.end_va {
            return Err(Errno::Inval as i64);
        }
        if vma.file_size > vma.mem_size {
            return Err(Errno::Inval as i64);
        }
        let seg_end = vma
            .seg_va_base
            .checked_add(vma.mem_size)
            .ok_or(Errno::Inval as i64)?;
        if seg_end > vma.end_va {
            return Err(Errno::Inval as i64);
        }

        for existing in self.vmas.iter().flatten() {
            if vma.start_va < existing.end_va && vma.end_va > existing.start_va {
                return Err(Errno::Busy as i64);
            }
        }

        for slot in self.vmas.iter_mut() {
            if slot.is_none() {
                *slot = Some(vma);
                self.vma_count += 1;
                self.total_mapped_bytes = self
                    .total_mapped_bytes
                    .saturating_add(vma.end_va - vma.start_va);
                self.demand_bytes_saved = self
                    .total_mapped_bytes
                    .saturating_sub(self.demand_bytes_faulted);
                return Ok(());
            }
        }
        Err(Errno::NoMem as i64)
    }

    /// Removes any VMA overlapping `[start_va, end_va)`. Returns count removed.
    pub fn remove_range(&mut self, start_va: u64, end_va: u64) -> usize {
        let mut removed = 0usize;
        for slot in self.vmas.iter_mut() {
            if let Some(vma) = *slot
                && vma.start_va < end_va
                && vma.end_va > start_va
            {
                *slot = None;
                self.vma_count = self.vma_count.saturating_sub(1);
                self.total_mapped_bytes = self
                    .total_mapped_bytes
                    .saturating_sub(vma.end_va - vma.start_va);
                removed += 1;
            }
        }
        self.demand_bytes_saved = self
            .total_mapped_bytes
            .saturating_sub(self.demand_bytes_faulted);
        removed
    }

    /// Finds the VMA covering `va`, if any.
    pub fn find_vma(&self, va: u64) -> Option<&DemandVma> {
        self.vmas.iter().flatten().find(|vma| vma.contains(va))
    }

    /// Checks whether `[start_va, end_va)` overlaps any registered VMA.
    pub fn overlaps(&self, start_va: u64, end_va: u64) -> bool {
        self.vmas
            .iter()
            .flatten()
            .any(|vma| start_va < vma.end_va && end_va > vma.start_va)
    }

    /// Iterates over all active VMAs in the address space.
    pub fn iter(&self) -> impl Iterator<Item = &DemandVma> {
        self.vmas.iter().flatten()
    }
}

/// Parsed demand-paging plan for an ELF64 executable (zero segment bodies loaded upfront).
#[derive(Debug, Clone)]
pub struct DemandElfPlan {
    pub entry_va: u64,
    pub machine: u16,
    pub tls_template: Option<TlsTemplate>,
    pub address_space: DemandAddressSpace,
    pub phdr_count: u16,
    pub load_segment_count: usize,
}

/// Materialized single 4 KiB page ready to install into a hardware [`PageTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandFaultPage {
    pub page_va: u64,
    pub flags: u32,
    pub page_flags: PageFlags,
    pub file_id: u32,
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
///
/// Enforces:
/// - Valid ELF64 little-endian magic and header bounds
/// - Canonical lower-half user address range `[USER_VA_MIN, USER_VA_MAX)` for `e_entry` and all
///   `PT_LOAD` / `PT_TLS` segments
/// - Strict W^X (`PF_W | PF_X` rejected with `Errno::Perm`)
/// - Non-overlapping page-aligned VMAs
pub fn parse_elf64_to_demand_vmas(
    elf_header_and_phdrs: &[u8],
    file_id: u32,
) -> Result<DemandElfPlan, i64> {
    if elf_header_and_phdrs.len() < core::mem::size_of::<Elf64Ehdr>() {
        return Err(Errno::Inval as i64);
    }
    let ehdr =
        unsafe { core::ptr::read_unaligned(elf_header_and_phdrs.as_ptr() as *const Elf64Ehdr) };
    // Verify "\x7fELF", ELFCLASS64 (2), ELFDATA2LSB (1)
    if &ehdr.e_ident[0..4] != b"\x7fELF" || ehdr.e_ident[4] != 2 || ehdr.e_ident[5] != 1 {
        return Err(Errno::Inval as i64);
    }
    if (ehdr.e_phentsize as usize) < core::mem::size_of::<Elf64Phdr>() {
        return Err(Errno::Inval as i64);
    }
    if ehdr.e_entry < USER_VA_MIN || ehdr.e_entry >= USER_VA_MAX {
        return Err(Errno::Inval as i64);
    }

    let mut aspace = DemandAddressSpace::new();
    let mut tls_template: Option<TlsTemplate> = None;
    let mut load_segment_count = 0usize;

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

        if ph.p_type == PT_TLS {
            if ph.p_filesz > ph.p_memsz {
                return Err(Errno::Inval as i64);
            }
            if ph.p_offset.checked_add(ph.p_filesz).is_none() {
                return Err(Errno::Inval as i64);
            }
            if ph.p_memsz > 0 && !is_valid_user_span(ph.p_vaddr, ph.p_memsz) {
                return Err(Errno::Inval as i64);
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
            return Err(Errno::Inval as i64);
        }
        if ph.p_offset.checked_add(ph.p_filesz).is_none() {
            return Err(Errno::Inval as i64);
        }
        if !is_valid_user_span(ph.p_vaddr, ph.p_memsz) {
            return Err(Errno::Inval as i64);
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
        // Strict W^X validation!
        if (flags & PROT_W) != 0 && (flags & PROT_X) != 0 {
            return Err(Errno::Perm as i64);
        }

        let start_va = ph.p_vaddr & !(DEMAND_PAGE_SIZE - 1);
        let seg_end = ph
            .p_vaddr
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
            seg_va_base: ph.p_vaddr,
            file_offset: ph.p_offset,
            file_size: ph.p_filesz,
            mem_size: ph.p_memsz,
            flags,
            file_id,
        })?;
        load_segment_count += 1;
    }

    if load_segment_count == 0 {
        return Err(Errno::Inval as i64);
    }

    Ok(DemandElfPlan {
        entry_va: ehdr.e_entry,
        machine: ehdr.e_machine,
        tls_template,
        address_space: aspace,
        phdr_count: ehdr.e_phnum,
        load_segment_count,
    })
}

/// Resolves a single-page demand fault for `fault_va` within `aspace`.
///
/// - Rejects unmapped addresses with `Errno::Fault` (`-14`).
/// - Rejects writes to non-writable pages (e.g. `.text` `RX` / `.rodata` `R`) with `Errno::Perm`.
/// - Reads **only** the 4 KiB page covering `fault_va` via `read_page_fn(file_id, file_off, dst)`
///   when overlapping the file-backed span; zero-fills any `.bss` tail beyond `file_size` without
///   touching disk for pure `.bss` pages.
/// - Updates `demand_pages_faulted` / `demand_bytes_faulted` / `demand_bytes_saved` telemetry.
pub fn resolve_demand_page_fault<F>(
    aspace: &mut DemandAddressSpace,
    fault_va: u64,
    is_write: bool,
    mut read_page_fn: F,
) -> Result<DemandFaultPage, i64>
where
    F: FnMut(u32, u64, &mut [u8]) -> Result<usize, i64>,
{
    let Some(vma) = aspace.find_vma(fault_va).copied() else {
        return Err(Errno::Fault as i64);
    };
    if vma.violates_wx() {
        return Err(Errno::Perm as i64);
    }
    if is_write && (vma.flags & PROT_W) == 0 {
        return Err(Errno::Perm as i64);
    }

    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
    let page_end = page_va + DEMAND_PAGE_SIZE;
    let mut frame_data = [0u8; DEMAND_PAGE_SIZE as usize];

    let file_va_start = vma.seg_va_base;
    let file_va_end = vma.seg_va_base.saturating_add(vma.file_size);
    let copy_start = page_va.max(file_va_start);
    let copy_end = page_end.min(file_va_end);

    let mut bytes_read_from_file = 0usize;
    if copy_end > copy_start {
        let dst_off = (copy_start - page_va) as usize;
        let want = (copy_end - copy_start) as usize;
        let file_off = vma.file_offset.saturating_add(copy_start - file_va_start);
        let got = read_page_fn(vma.file_id, file_off, &mut frame_data[dst_off..dst_off + want])?;
        let clamped = got.min(want);
        if clamped < want {
            frame_data[dst_off + clamped..dst_off + want].fill(0);
        }
        bytes_read_from_file = clamped;
    }

    let bytes_zero_filled = (DEMAND_PAGE_SIZE as usize).saturating_sub(bytes_read_from_file);

    aspace.demand_pages_faulted = aspace.demand_pages_faulted.saturating_add(1);
    aspace.demand_bytes_faulted = aspace
        .demand_bytes_faulted
        .saturating_add(DEMAND_PAGE_SIZE);
    aspace.demand_bytes_saved = aspace
        .total_mapped_bytes
        .saturating_sub(aspace.demand_bytes_faulted);

    Ok(DemandFaultPage {
        page_va,
        flags: vma.flags,
        page_flags: vma.to_page_flags(),
        file_id: vma.file_id,
        bytes_read_from_file,
        bytes_zero_filled,
        frame_data,
    })
}

/// Allocates a physical frame, copies a resolved [`DemandFaultPage`] into HHDM memory,
/// and maps it into the active hardware [`PageTable`] with exact W^X permissions.
pub fn map_demand_fault_page<A: Arch, FA: FrameAllocator>(
    pt: &mut A::PageTable,
    alloc: &mut FA,
    hhdm_offset: u64,
    page: &DemandFaultPage,
) -> Result<PhysAddr, HalError> {
    let pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
    let dst = (hhdm_offset + pa.as_u64()) as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(
            page.frame_data.as_ptr(),
            dst,
            DEMAND_PAGE_SIZE as usize,
        );
    }
    if let Err(e) = pt.map(
        VirtAddr::new(page.page_va),
        pa,
        page.page_flags,
        PageSize::Base,
        alloc,
    ) {
        alloc.dealloc_frame(pa);
        return Err(e);
    }
    Ok(pa)
}
