use alloc::vec::Vec;
use kernel_hal::{
    Arch, FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

pub const PT_LOAD: u32 = 1;
pub const PT_TLS: u32 = 7;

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
pub const USER_STACK_PAGES: usize = 16;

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
            let frame_pa = if let Some(existing_pa) = pt.translate(VirtAddr::new(page_va)) {
                // Overlapping PT_LOAD segment sharing this page boundary: reuse our mapped frame
                // and union page permissions instead of failing with AlreadyMapped.
                let pos = owned_pages
                    .iter()
                    .position(|(va, _, _)| *va == page_va)
                    .ok_or(HalError::AlreadyMapped)?;
                let (_, _, prev_flags) = owned_pages[pos];
                let merged = union_flags(prev_flags, flags);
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use kernel_hal::{CpuId, MsiConfig, SyscallHandler, TaskContext, TimerInfo, VmRegions};

    struct MockCtx;
    impl TaskContext for MockCtx {
        fn empty() -> Self {
            Self
        }
        fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
            Self
        }
    }

    #[derive(Default)]
    struct MockPageTable {
        entries: Vec<(u64, PhysAddr, PageFlags)>,
    }

    impl MockPageTable {
        fn flags_for(&self, va: u64) -> Option<PageFlags> {
            self.entries
                .iter()
                .find(|(v, _, _)| *v == va)
                .map(|(_, _, f)| *f)
        }
    }

    impl PageTable for MockPageTable {
        const LEVELS: usize = 4;

        fn map(
            &mut self,
            va: VirtAddr,
            pa: PhysAddr,
            flags: PageFlags,
            _size: PageSize,
            _alloc: &mut impl FrameAllocator,
        ) -> Result<(), HalError> {
            if self.entries.iter().any(|(v, _, _)| *v == va.as_u64()) {
                return Err(HalError::AlreadyMapped);
            }
            self.entries.push((va.as_u64(), pa, flags));
            Ok(())
        }

        fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
            let pos = self
                .entries
                .iter()
                .position(|(v, _, _)| *v == va.as_u64())
                .ok_or(HalError::NotMapped)?;
            let (_, pa, _) = self.entries.remove(pos);
            Ok(pa)
        }

        fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
            self.entries
                .iter()
                .find(|(v, _, _)| *v == va.as_u64())
                .map(|(_, pa, _)| *pa)
        }

        fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
            Ok(Self::default())
        }

        fn activate(&self) {}
        fn flush_page_local(_va: VirtAddr) {}
        fn flush_all_local() {}
    }

    struct MockArch;
    impl Arch for MockArch {
        const NAME: &'static str = "x86_64";
        const PAGE_SIZE: usize = 4096;
        const CACHE_LINE: usize = 64;
        const HHDM_OFFSET: u64 = 0;
        const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
        const USER_STACK_ENTRY_OFFSET: u64 = 8;
        type PageTable = MockPageTable;
        type Context = MockCtx;

        fn early_init() {}
        fn vm_regions() -> VmRegions {
            VmRegions {
                hhdm_base: 0,
                vmalloc_base: 0,
                mmio_base: 0,
                kernel_base: Self::KERNEL_BASE,
            }
        }
        fn active_page_table() -> Self::PageTable {
            MockPageTable::default()
        }
        fn clear_lower_half(_pt: &mut Self::PageTable) {}
        fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
            TimerInfo {
                irq_chip_name: "mock",
                timer_name: "mock",
                tick_hz: 100,
                ticks_per_ms: 1,
            }
        }
        fn init_syscalls(_handler: SyscallHandler) {}
        unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
            0
        }
        fn exit_userspace(_exit_code: isize) -> ! {
            loop {}
        }
        fn timer_ticks() -> u64 {
            0
        }
        fn allocate_msi(_target: CpuId, _vector: u8) -> MsiConfig {
            MsiConfig { address: 0, data: 0 }
        }
        unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
        fn cpu_id() -> CpuId {
            CpuId(0)
        }
        fn disable_irqs() {}
        fn enable_irqs() {}
        fn halt_once() {}
        fn halt_loop() -> ! {
            loop {}
        }
        fn spin_hint() {}
    }

    struct MockFrameAlloc {
        backing: Vec<u8>,
        next_page: usize,
    }

    impl MockFrameAlloc {
        fn new(num_pages: usize) -> Self {
            Self {
                backing: vec![0u8; num_pages * 4096],
                next_page: 0,
            }
        }

        fn hhdm_base(&self) -> u64 {
            self.backing.as_ptr() as u64
        }
    }

    impl FrameAllocator for MockFrameAlloc {
        fn alloc_frame(&mut self) -> Option<PhysAddr> {
            let max = self.backing.len() / 4096;
            if self.next_page >= max {
                return None;
            }
            let pa = (self.next_page * 4096) as u64;
            self.next_page += 1;
            Some(PhysAddr::new(pa))
        }
        fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
            let max = self.backing.len() / 4096;
            if self.next_page + count > max {
                return None;
            }
            let pa = (self.next_page * 4096) as u64;
            self.next_page += count;
            Some(PhysAddr::new(pa))
        }
        fn dealloc_frame(&mut self, _frame: PhysAddr) {}
    }

    fn build_elf(machine: u16, entry: u64, phdrs: &[Elf64Phdr], payload: &[u8]) -> Vec<u8> {
        let ehdr_size = core::mem::size_of::<Elf64Ehdr>();
        let phdr_size = core::mem::size_of::<Elf64Phdr>();
        let mut out = vec![0u8; ehdr_size + phdrs.len() * phdr_size + payload.len()];
        let mut e_ident = [0u8; 16];
        e_ident[0..4].copy_from_slice(b"\x7fELF");
        e_ident[4] = 2; // 64-bit
        e_ident[5] = 1; // little-endian
        let ehdr = Elf64Ehdr {
            e_ident,
            e_type: 2,
            e_machine: machine,
            e_version: 1,
            e_entry: entry,
            e_phoff: ehdr_size as u64,
            e_shoff: 0,
            e_flags: 0,
            e_ehsize: ehdr_size as u16,
            e_phentsize: phdr_size as u16,
            e_phnum: phdrs.len() as u16,
            e_shentsize: 0,
            e_shnum: 0,
            e_shstrndx: 0,
        };
        unsafe {
            core::ptr::write_unaligned(out.as_mut_ptr() as *mut Elf64Ehdr, ehdr);
            for (i, &ph) in phdrs.iter().enumerate() {
                core::ptr::write_unaligned(
                    out.as_mut_ptr().add(ehdr_size + i * phdr_size) as *mut Elf64Phdr,
                    ph,
                );
            }
        }
        let data_off = ehdr_size + phdrs.len() * phdr_size;
        out[data_off..data_off + payload.len()].copy_from_slice(payload);
        out
    }

    #[test]
    fn rejects_wrong_machine_and_kernel_half_addresses() {
        let payload = [0x90u8; 16];
        let data_off = (core::mem::size_of::<Elf64Ehdr>() + core::mem::size_of::<Elf64Phdr>()) as u64;
        let valid_ph = Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_X,
            p_offset: data_off,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 16,
            p_align: 4096,
        };

        // Wrong architecture (AArch64 binary on x86_64 host) -> rejected!
        let wrong_arch = build_elf(EM_AARCH64, 0x0040_0000, &[valid_ph], &payload);
        let mut alloc = MockFrameAlloc::new(32);
        let hhdm = alloc.hhdm_base();
        let mut pt = MockPageTable::default();
        assert_eq!(
            load_user_elf::<MockArch, _>(&wrong_arch, hhdm, &mut pt, &mut alloc),
            Err(HalError::Unsupported)
        );

        // Higher-half kernel p_vaddr -> rejected!
        let mut kernel_ph = valid_ph;
        kernel_ph.p_vaddr = 0xFFFF_8000_0000_0000;
        let evil_kernel = build_elf(EM_X86_64, 0x0040_0000, &[kernel_ph], &payload);
        assert_eq!(
            load_user_elf::<MockArch, _>(&evil_kernel, hhdm, &mut pt, &mut alloc),
            Err(HalError::Unsupported)
        );

        // NULL page p_vaddr -> rejected!
        let mut null_ph = valid_ph;
        null_ph.p_vaddr = 0x100;
        let evil_null = build_elf(EM_X86_64, 0x0040_0000, &[null_ph], &payload);
        assert_eq!(
            load_user_elf::<MockArch, _>(&evil_null, hhdm, &mut pt, &mut alloc),
            Err(HalError::Unsupported)
        );
    }

    #[test]
    fn handles_overlapping_pt_load_page_boundary_guard_page_and_pt_tls() {
        let mut payload = vec![0u8; 64];
        payload[0..16].fill(0xAA); // RX text bytes in first half of page 0x0040_0000
        payload[16..32].fill(0xBB); // RW data bytes in second half of SAME page 0x0040_0000
        payload[32..48].fill(0xCC); // PT_TLS init bytes

        let ph_count = 3;
        let data_off = (core::mem::size_of::<Elf64Ehdr>()
            + ph_count * core::mem::size_of::<Elf64Phdr>()) as u64;

        let ph_text = Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_X,
            p_offset: data_off,
            p_vaddr: 0x0040_0100,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 16,
            p_align: 16,
        };
        let ph_data = Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_W,
            p_offset: data_off + 16,
            p_vaddr: 0x0040_0800, // shares page 0x0040_0000 with ph_text!
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 32,
            p_align: 16,
        };
        let ph_tls = Elf64Phdr {
            p_type: PT_TLS,
            p_flags: PF_W,
            p_offset: data_off + 32,
            p_vaddr: 0x0040_0900,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 48,
            p_align: 16,
        };

        let elf = build_elf(EM_X86_64, 0x0040_0100, &[ph_text, ph_data, ph_tls], &payload);
        let mut alloc = MockFrameAlloc::new(32);
        let hhdm = alloc.hhdm_base();
        let mut pt = MockPageTable::default();

        let loaded = load_user_elf::<MockArch, _>(&elf, hhdm, &mut pt, &mut alloc).unwrap();
        assert_eq!(loaded.entry_va, 0x0040_0100);
        // 1 shared PT_LOAD page + 4 stack pages = 5 mapped pages.
        assert_eq!(loaded.mapped_pages, 1 + USER_STACK_PAGES);

        // Shared page must have unioned permissions (readable + writable + executable)
        // and preserve BOTH segments' bytes intact!
        let shared_flags = pt.flags_for(0x0040_0000).unwrap();
        assert!(shared_flags.readable);
        assert!(shared_flags.writable);
        assert!(shared_flags.executable);
        assert!(shared_flags.user);

        let shared_pa = pt.translate(VirtAddr::new(0x0040_0000)).unwrap().as_u64() as usize;
        assert_eq!(&alloc.backing[shared_pa + 0x100..shared_pa + 0x110], &[0xAAu8; 16]);
        assert_eq!(&alloc.backing[shared_pa + 0x800..shared_pa + 0x810], &[0xBBu8; 16]);
        assert_eq!(&alloc.backing[shared_pa + 0x810..shared_pa + 0x820], &[0x00u8; 16]);

        // Guard page directly below user stack MUST be unmapped!
        assert_eq!(loaded.stack_guard_va, USER_VA_MAX);
        assert!(
            pt.translate(VirtAddr::new(loaded.stack_guard_va)).is_none(),
            "stack guard page must remain unmapped"
        );
        // First mapped stack page directly above guard page MUST be mapped RW, non-executable.
        let sp_first = pt.flags_for(loaded.stack_guard_va + 4096).unwrap();
        assert!(sp_first.writable && !sp_first.executable && sp_first.user);

        // PT_TLS template must be extracted accurately.
        assert_eq!(
            loaded.tls_template,
            Some(TlsTemplate {
                vaddr: 0x0040_0900,
                file_offset: data_off + 32,
                file_size: 16,
                mem_size: 48,
                align: 16,
            })
        );
    }
}
